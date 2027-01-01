//! Reconstruct shared retirement inputs from exact original sources at one cut.
use super::*;
use crate::core::index::{
    DeviceId, FileId, IndexRecord, MembershipView, NamespaceKind, ObjectIdentity, RetentionPolicy,
    SegmentRef, VersionBody,
    apply::IndexEvent,
    causal_source::CausalSource,
    finality::AnchorCandidate,
    membership::{AuthorityEvent, finality::FrozenMembershipCache},
};
use crate::core::storage::metadata_store::{
    SegmentMeta, StoredVersion, Table, TxRead, decode_segment_key,
};
use crate::core::wire::WireValue;
use crate::core::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}

#[derive(Clone)]
pub(in crate::core) struct Cut {
    predecessor: Option<[u8; 32]>,
    pub(super) through: BTreeMap<DeviceId, u64>,
    hashes: BTreeMap<(DeviceId, u64), [u8; 32]>,
    boundary: Option<(DeviceId, u64, u32)>,
}
impl Cut {
    /// Construct an exact, already-applied whole-segment cut.
    pub(in crate::core) fn at_frontier(tx: &impl TxRead, frontier: &[SegmentRef]) -> Result<Self> {
        crate::core::index::causality::validate_frontier(frontier)?;
        let mut through = BTreeMap::new();
        let mut hashes = BTreeMap::new();
        for tip in frontier {
            let Some(entry) = tx.frontier(&tip.device)? else {
                return Err(invalid("Retirement anchor cut is not completely applied"));
            };
            if entry.applied_seq < tip.seq {
                return Err(invalid("Retirement anchor cut is not completely applied"));
            }
            if let Some(hash) = tx.segment_hash(&tip.device, tip.seq)? {
                if hash != tip.hash {
                    return Err(invalid("Retirement anchor cut is not completely applied"));
                }
            } else if entry.seq == tip.seq {
                if entry.hash != tip.hash {
                    return Err(invalid("Retirement anchor cut is not completely applied"));
                }
            } else if !crate::core::storage::anchor_archive::has_anchored_tip(tx, *tip)? {
                return Err(invalid("Retirement anchor cut is not completely applied"));
            }
            through.insert(tip.device, tip.seq);
            hashes.insert((tip.device, tip.seq), tip.hash);
        }
        Ok(Self {
            through,
            hashes,
            predecessor: None,
            boundary: None,
        })
    }
    pub(in crate::core) fn before(source: &CausalSource<'_>, ordinal: u32) -> Self {
        let mut through = source
            .frontier
            .iter()
            .map(|p| (p.device, p.seq))
            .collect::<BTreeMap<_, _>>();
        let hashes = source
            .frontier
            .iter()
            .map(|p| ((p.device, p.seq), p.hash))
            .collect::<BTreeMap<_, _>>();
        through.insert(
            source.device,
            if ordinal == 0 {
                source.seq - 1
            } else {
                source.seq
            },
        );
        Self {
            through,
            hashes,
            predecessor: None,
            boundary: Some((source.device, source.seq, ordinal)),
        }
    }
    pub(super) fn contains(&self, device: DeviceId, seq: u64, ordinal: u32) -> bool {
        seq != 0
            && self.through.get(&device).copied().unwrap_or(0) >= seq
            && !self
                .boundary
                .is_some_and(|(d, s, o)| d == device && s == seq && ordinal >= o)
    }
    pub(super) fn before_event(tx: &impl TxRead, event: &IndexEvent) -> Result<Self> {
        let hash = tx
            .segment_hash(&event.device, event.seq)?
            .ok_or_else(|| invalid("Cut source hash is missing"))?;
        let source = CausalSource::read(
            tx,
            SegmentRef {
                device: event.device,
                seq: event.seq,
                hash,
            },
        )?;
        Ok(Self::before(&source, event.ordinal))
    }
    pub(super) fn membership(&self, tx: &impl TxRead) -> Result<MembershipView> {
        self.membership_cached(tx, None)
    }

    fn membership_cached(
        &self,
        tx: &impl TxRead,
        cache: Option<&mut FrozenMembershipCache>,
    ) -> Result<MembershipView> {
        let mut events = Vec::new();
        for (_, event) in crate::core::storage::source_index::authority_inputs(tx)? {
            if !self.contains(event.device, event.seq, event.ordinal) {
                continue;
            }
            let meta = tx
                .segment_meta(&event.device, event.seq)?
                .ok_or_else(|| invalid("Cut authority source is missing"))?;
            let reference = SegmentRef {
                device: event.device,
                seq: event.seq,
                hash: meta.hash,
            };
            events.push(AuthorityEvent {
                authority: crate::core::storage::source_clocks::authority_context(tx, reference)?,
                record: event.record,
                record_body: event.record_body,
                device: event.device,
                seq: event.seq,
                epoch: meta.epoch,
                time_ms: event.time_ms,
                hash: meta.hash,
                deps: meta.deps,
                ordinal: event.ordinal,
            });
        }
        let frontier = self
            .through
            .iter()
            .filter(|(_, seq)| **seq != 0)
            .map(|(device, seq)| {
                // An anchor covers whole carriers. Even an earlier record ordinal
                // cannot observe an anchor that confirms its own current carrier.
                let seq = if self
                    .boundary
                    .is_some_and(|(d, s, _)| d == *device && s == *seq)
                {
                    seq - 1
                } else {
                    *seq
                };
                Ok(SegmentRef {
                    device: *device,
                    seq,
                    hash: if seq == 0 {
                        [0; 32]
                    } else if let Some(hash) = self.hashes.get(&(*device, seq)).copied() {
                        hash
                    } else {
                        tx.segment_hash(device, seq)?
                            .ok_or_else(|| invalid("Cut source identity is missing"))?
                    },
                })
            })
            .collect::<Result<Vec<_>>>()?;
        crate::core::storage::finality::rebuild(
            tx,
            &tx.identity()?.trust_anchor,
            &events,
            Some(&frontier),
            cache,
        )
    }
}

#[derive(Clone, PartialEq, Eq)]
struct Input {
    id: VersionId,
    file: FileId,
    position: Position,
    identity: ObjectIdentity,
    parents: Vec<VersionId>,
    kind: u8,
    body_hash: [u8; 32],
    epoch: crate::core::index::KeyEpoch,
    time_ms: u64,
    seen_hint: bool,
    /// Ciphertext hashes of the units the record lists, in order.
    units: Vec<[u8; 32]>,
}
type Position = (DeviceId, u64, u32);
fn insert(
    tx: &impl TxRead,
    cut: &Cut,
    predecessor_compacted: Option<[u8; 32]>,
    out: &mut Originals,
    version: StoredVersion,
) -> Result<()> {
    if !cut.contains(version.device, version.seq, version.ordinal) {
        return Ok(());
    }
    if let Some(prev) = predecessor_compacted
        && crate::core::storage::anchor_archive::compacted_version(tx, prev, version.record.id)?
    {
        return Ok(());
    }
    version.validate_original()?;
    crate::core::storage::source_index::require_version(tx, &version)?;
    let meta = tx
        .segment_meta(&version.device, version.seq)?
        .ok_or_else(|| invalid("Cut version metadata is missing"))?;
    if meta.epoch != version.epoch || version.time_ms > meta.time_ms {
        return Err(invalid("Cut version source facts differ"));
    }
    let position = (version.device, version.seq, version.ordinal);
    let value = Input {
        id: version.record.id,
        file: version.record.file,
        position,
        identity: version.record.identity.clone(),
        parents: version.record.parents.clone(),
        kind: match version.record.body {
            VersionBody::FileTombstone => 0,
            VersionBody::Content(_) => 1,
            VersionBody::Directory(_) => 2,
            VersionBody::DirectoryTombstone => 3,
        },
        body_hash: *blake3::hash(version.original_record_body.body()).as_bytes(),
        epoch: version.epoch,
        time_ms: version.time_ms,
        seen_hint: false,
        units: version
            .record
            .content()
            .map(|body| body.units.iter().map(|unit| unit.id).collect())
            .unwrap_or_default(),
    };
    out.add(tx, value)
}

mod originals;
use originals::Originals;

pub(in crate::core) type ArchivedOriginal<'a> = &'a dyn Fn(SegmentRef) -> Result<Option<Vec<u8>>>;

fn versions(
    tx: &impl TxRead,
    cut: &Cut,
    sources: &BTreeMap<(DeviceId, u64), SegmentMeta>,
    archive: Option<ArchivedOriginal<'_>>,
    out: &mut Originals,
) -> Result<BTreeSet<(DeviceId, u64)>> {
    let predecessor_compacted = cut.predecessor.filter(|prev| {
        *prev
            != tx
                .identity()
                .map(|id| id.trust_anchor.genesis_hash)
                .unwrap_or([0; 32])
    });
    let mut verified_sources = BTreeSet::new();
    crate::core::storage::entry_store::visit_version_records(tx, |_, v| {
        insert(tx, cut, predecessor_compacted, out, v)
    })?;
    crate::core::storage::checkpoint_merge::visit_retained(tx, |original| {
        if !cut.contains(
            original.source.device,
            original.source.seq,
            original.ordinal,
        ) {
            return Ok(());
        }
        if let IndexRecord::Version(record) = original.record(
            tx.crypto().version_file(),
            &crate::core::storage::manifest_pages::TxPages(tx),
        )? {
            insert(
                tx,
                cut,
                predecessor_compacted,
                out,
                StoredVersion {
                    record,
                    device: original.source.device,
                    seq: original.source.seq,
                    ordinal: original.ordinal,
                    epoch: original.epoch,
                    time_ms: original.time_ms,
                    original_record_body: original.record_body,
                },
            )?;
        }
        Ok(())
    })?;
    let keys = tx
        .epoch_keys()?
        .into_iter()
        .map(|(e, k)| (e, crate::core::index::segment::index_key(&k)))
        .collect::<BTreeMap<_, _>>();
    let mut inspect_signed = |device, seq, bytes: &[u8], verified_sources: &mut BTreeSet<_>| {
        let header = crate::core::index::segment::verify_signature(bytes)?;
        let key = keys
            .get(&header.epoch)
            .ok_or_else(|| invalid("Cut original key is missing"))?;
        let source = crate::core::index::segment::decode_index_segment(
            bytes,
            key,
            tx.crypto().object_identity_key(),
            &crate::core::storage::manifest_pages::TxPages(tx),
        )?;
        let meta = tx
            .segment_meta(&device, seq)?
            .ok_or_else(|| invalid("Cut signed source metadata is missing"))?;
        // A checkpoint does not say how long a segment below its base was: that length
        // is recorded as zero, and the hash compared here fixes the bytes.
        if source.device != device
            || source.seq != seq
            || tx.segment_hash(&device, seq)?
                != Some(crate::core::index::segment::segment_hash(bytes))
            || meta.epoch != source.epoch
            || meta.format != source.format
            || meta.prev != source.prev
            || meta.deps != source.causality.listed
            || meta.time_ms != source.time_ms
            || meta.batch != source.batch
            || (meta.len != bytes.len() as u64
                && !(meta.len == 0
                    && crate::core::storage::source_clocks::check_anchored_metadata(
                        tx,
                        SegmentRef {
                            device,
                            seq,
                            hash: meta.hash,
                        },
                        &meta,
                    )?))
            || {
                let reference = SegmentRef {
                    device,
                    seq,
                    hash: meta.hash,
                };
                let (past, authority) =
                    crate::core::storage::source_clocks::complete(tx, &source, meta.hash)?;
                crate::core::storage::source_clocks::read(tx, reference)? != past
                    || crate::core::storage::source_clocks::authority_context(tx, reference)?
                        != authority
            }
            || crate::core::storage::source_clocks::base_context(
                tx,
                SegmentRef {
                    device,
                    seq,
                    hash: meta.hash,
                },
            )? != source.causality.base
        {
            return Err(invalid("Cut signed original position differs"));
        }
        verified_sources.insert((device, seq));
        for (ordinal, record) in source.records.iter().enumerate() {
            if let IndexRecord::Version(record) = record {
                insert(
                    tx,
                    cut,
                    predecessor_compacted,
                    out,
                    StoredVersion {
                        record: record.clone(),
                        device,
                        seq,
                        ordinal: ordinal as u32,
                        epoch: source.epoch,
                        time_ms: source.record_commit(ordinal)?.commit_time_ms,
                        original_record_body: source.record_body(ordinal)?.clone(),
                    },
                )?;
            }
        }
        Ok(())
    };
    tx.visit_raw(Table::Segments, &[], None, |position, wire| {
        let (device, seq) = decode_segment_key(position)?;
        if cut.through.get(&device).copied().unwrap_or(0) >= seq {
            inspect_signed(device, seq, wire, &mut verified_sources)?;
        }
        Ok(())
    })?;
    // The write-transaction backend cannot reopen SegmentMeta from inside a
    // visit callback. Read the proof carriers after the metadata scan closes.
    for (&(device, seq), meta) in sources {
        if verified_sources.contains(&(device, seq)) {
            continue;
        }
        let reference = SegmentRef {
            device,
            seq,
            hash: meta.hash,
        };
        if crate::core::storage::checkpoint_sources::read_if_retained(tx, reference)?.is_some() {
            continue;
        }
        let position = crate::core::storage::metadata_store::segment_key(&device, seq);
        let proof = tx
            .get_plain::<Vec<u8>>(Table::BootstrapSources, &position)?
            .or(tx.get_plain::<Vec<u8>>(Table::AuthoritySegments, &position)?);
        if let Some(wire) = proof {
            inspect_signed(device, seq, &wire, &mut verified_sources)?;
        } else if let Some(archive) = archive
            && let Some(wire) = archive(reference)?
        {
            inspect_signed(device, seq, &wire, &mut verified_sources)?;
        }
    }
    tx.visit_raw(Table::AuthorIndex, &[], None, |key, value| {
        if key.len() < 45 || !value.is_empty() {
            return Err(invalid("Cut author hint is malformed"));
        }
        if key[44] != 1 {
            return Ok(());
        }
        if key.len() != 93 {
            return Err(invalid("Cut version hint has invalid width"));
        }
        let device = DeviceId(crate::core::helpers::try_bytes_into(&key[..32])?);
        let seq = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key[32..40])?);
        let ordinal = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&key[40..44])?);
        if !cut.contains(device, seq, ordinal) {
            return Ok(());
        }
        if let Some(prev) = predecessor_compacted {
            let vid = VersionId(crate::core::helpers::try_bytes_into(&key[61..])?);
            if crate::core::storage::anchor_archive::compacted_version(tx, prev, vid)? {
                return Ok(());
            }
        }
        out.check_hint((device, seq, ordinal), &key[45..61], &key[61..])
    })?;
    out.check_unseen(tx)?;
    Ok(verified_sources)
}

struct CutVersions {
    heads: BTreeSet<VersionId>,
    active: BTreeMap<VersionId, Input>,
    protected_conflict_ancestors: BTreeSet<VersionId>,
}

fn conflict_ancestors(
    heads: &BTreeSet<VersionId>,
    active: &BTreeMap<VersionId, Input>,
) -> BTreeSet<VersionId> {
    let mut non_tombstone_heads: BTreeMap<FileId, Vec<VersionId>> = BTreeMap::new();
    for head in heads {
        if let Some(input) = active.get(head)
            && matches!(input.kind, 1 | 2)
        {
            non_tombstone_heads
                .entry(input.file)
                .or_default()
                .push(*head);
        }
    }
    let mut protected = BTreeSet::new();
    for (file, file_heads) in non_tombstone_heads {
        if file_heads.len() < 2 {
            continue;
        }
        let mut stack = file_heads;
        while let Some(current) = stack.pop() {
            let Some(input) = active.get(&current) else {
                continue;
            };
            for &parent in &input.parents {
                if active.get(&parent).is_some_and(|p| p.file == file) && protected.insert(parent) {
                    stack.push(parent);
                }
            }
        }
    }
    protected
}

/// Original authenticated source expected for a shown version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::core) struct ShownSource {
    id: VersionId,
    position: Position,
    epoch: crate::core::index::KeyEpoch,
    time_ms: u64,
    body_hash: [u8; 32],
}

impl ShownSource {
    fn matches(&self, version: &StoredVersion) -> bool {
        self.id == version.record.id
            && self.position == (version.device, version.seq, version.ordinal)
            && self.epoch == version.epoch
            && self.time_ms == version.time_ms
            && self.body_hash == *blake3::hash(version.original_record_body.body()).as_bytes()
    }

    /// Load the complete unmodified original at the authenticated position.
    /// `archived` gives a source packet kept only in the anchor archive, as a
    /// device that joined from a checkpoint holds it.
    #[allow(dead_code)]
    pub(in crate::core) fn original(
        &self,
        tx: &impl TxRead,
        archived: &dyn Fn(DeviceId, u64) -> Result<Option<Vec<u8>>>,
    ) -> Result<([u8; 32], StoredVersion)> {
        let (device, seq, ordinal) = self.position;
        let hash = tx
            .segment_hash(&device, seq)?
            .ok_or_else(|| invalid("Shown version source hash is missing"))?;
        if let Some(version) = tx.version(&self.id)?
            && self.matches(&version)
        {
            return Ok((hash, version));
        }
        let mut retained = None;
        crate::core::storage::checkpoint_merge::visit_retained(tx, |original| {
            if (
                original.source.device,
                original.source.seq,
                original.ordinal,
            ) == self.position
                && let IndexRecord::Version(record) = original.record(
                    tx.crypto().version_file(),
                    &crate::core::storage::manifest_pages::TxPages(tx),
                )?
            {
                retained = Some(StoredVersion {
                    epoch: original.epoch,
                    record,
                    device,
                    seq,
                    ordinal,
                    time_ms: original.time_ms,
                    original_record_body: original.record_body,
                });
            }
            Ok(())
        })?;
        if let Some(version) = retained.filter(|version| self.matches(version)) {
            return Ok((hash, version));
        }
        let source = match tx.get_raw(
            Table::Segments,
            &crate::core::storage::metadata_store::segment_key(&device, seq),
        )? {
            Some(source) => source,
            None => archived(device, seq)?
                .ok_or_else(|| invalid("Shown version has no exact original"))?,
        };
        if crate::core::index::segment::segment_hash(&source) != hash {
            return Err(invalid("Shown version packet differs from its source"));
        }
        let master = tx
            .epoch_keys()?
            .into_iter()
            .find(|(epoch, _)| *epoch == self.epoch)
            .ok_or_else(|| invalid("Shown version epoch key is missing"))?
            .1;
        let segment = crate::core::index::segment::decode_index_segment(
            &source,
            &crate::core::index::segment::index_key(&master),
            tx.crypto().object_identity_key(),
            &crate::core::storage::manifest_pages::TxPages(tx),
        )?;
        let Some(IndexRecord::Version(record)) = segment.records.get(ordinal as usize) else {
            return Err(invalid(
                "Shown version packet does not contain its original",
            ));
        };
        let version = StoredVersion {
            epoch: segment.epoch,
            record: record.clone(),
            device: segment.device,
            seq: segment.seq,
            ordinal,
            time_ms: segment.record_commit(ordinal as usize)?.commit_time_ms,
            original_record_body: segment.record_body(ordinal as usize)?.clone(),
        };
        if !self.matches(&version) {
            return Err(invalid(
                "Shown version original differs from authenticated cut",
            ));
        }
        Ok((hash, version))
    }
}

impl CutVersions {
    /// Apply the signed time limits and minimum version count to the cut.
    #[allow(dead_code)]
    fn policy_retained(
        &self,
        policy: &RetentionPolicy,
        finalized_epoch_ms: u64,
        shown: &BTreeMap<FileId, VersionId>,
        finalized_retirements: &BTreeSet<VersionId>,
    ) -> BTreeSet<VersionId> {
        let mut files = BTreeMap::<FileId, Vec<&Input>>::new();
        for input in self.active.values() {
            if !finalized_retirements.contains(&input.id) {
                files.entry(input.file).or_default().push(input);
            }
        }
        let mut retained = BTreeSet::new();
        for (file, mut versions) in files {
            let retained_trash = shown
                .get(&file)
                .and_then(|id| self.active.get(id))
                .is_some_and(|input| {
                    input.kind == 0
                        && finalized_epoch_ms.saturating_sub(input.time_ms)
                            <= policy.effective_trash_max_age_ms()
                });
            versions.sort_unstable_by_key(|v| std::cmp::Reverse((v.time_ms, v.id)));
            for (rank, input) in versions.into_iter().enumerate() {
                if retained_trash
                    || rank < policy.min_versions_per_file as usize
                    || finalized_epoch_ms.saturating_sub(input.time_ms)
                        <= policy.effective_version_max_age_ms()
                {
                    retained.insert(input.id);
                }
            }
        }
        retained
    }

    /// Return the complement of the retention rules inside this authenticated cut.
    #[allow(dead_code)]
    fn compacted(
        &self,
        policy_retained: &BTreeSet<VersionId>,
        retirement_pending: &BTreeSet<VersionId>,
        finalized: &BTreeSet<VersionId>,
        now: u64,
        trash_age: u64,
    ) -> BTreeSet<VersionId> {
        let mut counts = BTreeMap::<FileId, usize>::new();
        for head in &self.heads {
            *counts.entry(self.active[head].file).or_default() += 1;
        }
        let mut parents = BTreeSet::new();
        for head in &self.heads {
            let input = &self.active[head];
            let expired = input.kind == 0
                && counts[&input.file] == 1
                && now.saturating_sub(input.time_ms) > trash_age;
            for parent in &input.parents {
                if !expired || !finalized.contains(parent) {
                    parents.insert(*parent);
                }
            }
        }
        self.active
            .keys()
            .copied()
            .filter(|id| {
                !self.heads.contains(id)
                    && !parents.contains(id)
                    && !policy_retained.contains(id)
                    && !retirement_pending.contains(id)
            })
            .collect()
    }
}

fn ordered_sources(
    tx: &impl TxRead,
    cut: &Cut,
    archive: Option<ArchivedOriginal<'_>>,
    originals: &mut Originals,
) -> Result<Vec<(DeviceId, u64)>> {
    let mut pending = BTreeMap::new();
    tx.visit_raw(Table::SegmentMeta, &[], None, |key, bytes| {
        let (device, seq) = decode_segment_key(key)?;
        if cut.through.get(&device).copied().unwrap_or(0) >= seq {
            pending.insert((device, seq), SegmentMeta::decode_wire(bytes)?);
        }
        Ok(())
    })?;
    let verified_sources = versions(tx, cut, &pending, archive, originals)?;
    // Sparse ordering is available only after the admitted head has supplied a
    // verified base at or below this entire cut.
    let mut compacted = BTreeMap::new();
    let genesis_hash = tx.identity()?.trust_anchor.genesis_hash;
    for anchor in [
        cut.predecessor,
        crate::core::storage::anchor_archive::head(tx)?
            .map(|head| head.proof.candidate.previous_anchor),
    ]
    .into_iter()
    .flatten()
    {
        if anchor == genesis_hash {
            continue;
        }
        let Ok(base) = crate::core::storage::anchor_archive::frontier_for_anchor(tx, anchor) else {
            continue;
        };
        if base.iter().all(|tip| {
            cut.through
                .get(&tip.device)
                .is_some_and(|seq| *seq >= tip.seq)
        }) {
            for tip in base {
                compacted
                    .entry(tip.device)
                    .and_modify(|seq: &mut u64| *seq = (*seq).max(tip.seq))
                    .or_insert(tip.seq);
            }
        }
    }
    for ((device, seq), meta) in &pending {
        if verified_sources.contains(&(*device, *seq)) {
            continue;
        }
        let reference = SegmentRef {
            device: *device,
            seq: *seq,
            hash: meta.hash,
        };
        if crate::core::storage::source_clocks::check_anchored_metadata(tx, reference, meta)? {
            continue;
        }
        if crate::core::storage::checkpoint_sources::read_if_retained(tx, reference)?.is_some() {
            continue;
        }
        if *seq <= compacted.get(device).copied().unwrap_or(0)
            && tx.segment_hash(device, *seq)? == Some(meta.hash)
            && tx
                .get_raw_prefix(
                    Table::SegVersions,
                    &crate::core::storage::metadata_store::segment_key(device, *seq),
                    0,
                )?
                .is_none()
            && crate::core::storage::source_clocks::read(tx, reference).is_ok()
        {
            continue;
        }
        crate::core::storage::checkpoint_sources::read(tx, reference)?;
    }
    let mut through = BTreeMap::<DeviceId, u64>::new();
    let mut order = Vec::with_capacity(pending.len());
    while !pending.is_empty() {
        let covered = |device, seq| {
            seq <= through.get(&device).copied().unwrap_or(0)
                || (seq <= compacted.get(&device).copied().unwrap_or(0)
                    && pending.range((device, 0)..=(device, seq)).next().is_none())
        };
        let ready = pending
            .iter()
            .filter(|((device, seq), meta)| {
                covered(*device, seq - 1) && meta.deps.iter().all(|p| covered(p.device, p.seq))
            })
            .min_by_key(|((d, s), m)| (m.time_ms, *d, *s))
            .map(|(p, _)| *p)
            .ok_or_else(|| invalid("Cut source order is incomplete"))?;
        pending.remove(&ready);
        through.insert(ready.0, ready.1);
        order.push(ready);
    }
    for (device, expected) in &cut.through {
        if *expected <= compacted.get(device).copied().unwrap_or(0)
            && through.get(device).copied().unwrap_or(0) < *expected
        {
            through.insert(*device, *expected);
        }
    }
    require_complete_order(cut, &through)?;
    Ok(order)
}

fn versions_and_heads(
    tx: &impl TxRead,
    cut: &Cut,
    membership: &MembershipView,
    archive: Option<ArchivedOriginal<'_>>,
) -> Result<CutVersions> {
    let mut rows = Originals::All(BTreeMap::new());
    let order = ordered_sources(tx, cut, archive, &mut rows)?;
    let Originals::All(originals) = rows else {
        return Err(Error::Aborted);
    };
    let mut active = BTreeMap::<VersionId, &Input>::new();
    let mut file_heads = BTreeMap::<FileId, Vec<VersionId>>::new();
    let mut file_kinds = BTreeMap::<FileId, bool>::new();
    let mut file_identities = BTreeMap::<FileId, ObjectIdentity>::new();
    let identity_key = tx
        .crypto()
        .object_identity_key()
        .ok_or_else(|| invalid("Cut object identity master key is missing"))?;
    let genesis_hash = tx.identity()?.trust_anchor.genesis_hash;
    let base_anchor = cut.predecessor.filter(|prev| *prev != genesis_hash);
    let base_seqs: BTreeMap<DeviceId, u64> = if let Some(prev) = base_anchor {
        crate::core::storage::anchor_archive::frontier_for_anchor(tx, prev)?
            .into_iter()
            .map(|tip| (tip.device, tip.seq))
            .collect()
    } else {
        BTreeMap::new()
    };
    let mut base_heads_by_file: BTreeMap<FileId, Vec<VersionId>> = BTreeMap::new();
    if let Some(prev) = base_anchor {
        crate::core::storage::anchor_archive::visit_head_versions(tx, prev, |file, id| {
            base_heads_by_file.entry(file).or_default().push(id);
            Ok(())
        })?;
    }
    let is_pre_base = |device: DeviceId, seq: u64| {
        base_anchor.is_some()
            && base_seqs
                .get(&device)
                .is_some_and(|&base_seq| seq <= base_seq)
    };
    let commit_key = |input: &Input| {
        (
            input.time_ms,
            input.position.0,
            input.position.1,
            input.position.2,
        )
    };
    let mut seeded_files = BTreeSet::new();
    // Phase 1 (`FORMAT.md §6.4 / §8 step 5`): accept surviving uncompacted pre-base
    // `Entries` directly and initialize per-`FileId` head sets from `base_anchor`'s
    // `head_bitmap_pages`, without re-deriving backward ancestry across compacted parents.
    if base_anchor.is_some() {
        for ready in &order {
            if !is_pre_base(ready.0, ready.1) || !membership.can_write_at(&ready.0, ready.1) {
                continue;
            }
            for (_, input) in originals.range((ready.0, ready.1, 0)..=(ready.0, ready.1, u32::MAX))
            {
                if let Some(existing) = active.get(&input.id) {
                    if commit_key(input) < commit_key(existing) {
                        active.insert(input.id, input);
                    }
                    continue;
                }
                identity_key.verify(&input.identity, input.file)?;
                let directory = matches!(input.kind, 2 | 3);
                active.insert(input.id, input);
                file_kinds.entry(input.file).or_insert(directory);
                file_identities
                    .entry(input.file)
                    .or_insert_with(|| input.identity.clone());
            }
        }
        for (file, ids) in &base_heads_by_file {
            let mut present: Vec<VersionId> = ids
                .iter()
                .copied()
                .filter(|id| active.contains_key(id))
                .collect();
            present.sort();
            present.dedup();
            if !present.is_empty() {
                seeded_files.insert(*file);
                file_heads.insert(*file, present);
            }
        }
    }
    // Phase 2: apply suffix segments (and all segments when `base_anchor == genesis_hash`,
    // plus any pre-base file without seeded head rows) in causal order.
    for ready in order {
        if !membership.can_write_at(&ready.0, ready.1) {
            continue;
        }
        let pre_base = is_pre_base(ready.0, ready.1);
        for (_, input) in originals.range((ready.0, ready.1, 0)..=(ready.0, ready.1, u32::MAX)) {
            if pre_base && seeded_files.contains(&input.file) {
                continue;
            }
            if !pre_base {
                if let Some(existing) = active.get(&input.id) {
                    if commit_key(input) < commit_key(existing) {
                        active.insert(input.id, input);
                    }
                    continue;
                }
            }
            identity_key.verify(&input.identity, input.file)?;
            let directory = matches!(input.kind, 2 | 3);
            if !pre_base {
                let mut parent_valid = true;
                if input.parents.is_empty() {
                    if matches!(input.kind, 0 | 3) {
                        parent_valid = false;
                    }
                } else {
                    let mut own_parent = false;
                    for parent in &input.parents {
                        if let Some(parent_input) = active.get(parent) {
                            let parent_dir = matches!(parent_input.kind, 2 | 3);
                            if parent_input.identity.namespace_kind != input.identity.namespace_kind
                                || parent_dir != directory
                                || (input.identity.namespace_kind == NamespaceKind::Object
                                    && (parent_input.file != input.file
                                        || parent_input.identity != input.identity))
                            {
                                parent_valid = false;
                                break;
                            }
                            own_parent |= parent_input.file == input.file;
                        } else if let Some(prev) = base_anchor
                            && let Some(compacted) =
                                crate::core::storage::anchor_archive::compacted_version_entry(
                                    tx, prev, *parent,
                                )?
                        {
                            if compacted.class.namespace_kind() != input.identity.namespace_kind
                                || compacted.class.is_directory() != directory
                                || (input.identity.namespace_kind == NamespaceKind::Object
                                    && compacted.file != input.file)
                            {
                                parent_valid = false;
                                break;
                            }
                            own_parent |= compacted.file == input.file;
                        } else {
                            parent_valid = false;
                            break;
                        }
                    }
                    if !own_parent {
                        parent_valid = false;
                    }
                }
                if !parent_valid
                    || type_conflict_at_cut(input, &active, &file_identities)
                    || file_kinds.get(&input.file).is_some_and(|k| *k != directory)
                {
                    continue;
                }
            }
            active.insert(input.id, input);
            file_kinds.entry(input.file).or_insert(directory);
            file_identities
                .entry(input.file)
                .or_insert_with(|| input.identity.clone());
            let mut graph = BTreeMap::from([(input.id, Some(input.parents.clone()))]);
            let mut next = Vec::new();
            let mut superseded = false;
            for head in file_heads.get(&input.file).into_iter().flatten() {
                let mut lookup = |id: &VersionId| Ok(active.get(id).map(|v| v.parents.clone()));
                if crate::core::index::apply::input_has_ancestor(
                    input.id,
                    *head,
                    &mut lookup,
                    &mut graph,
                )? {
                    continue;
                }
                superseded |= crate::core::index::apply::input_has_ancestor(
                    *head,
                    input.id,
                    &mut lookup,
                    &mut graph,
                )?;
                next.push(*head);
            }
            if !superseded {
                next.push(input.id);
            }
            next.sort();
            next.dedup();
            if next.is_empty() {
                return Err(invalid("Cut file heads are empty"));
            }
            file_heads.insert(input.file, next);
        }
    }
    let heads: BTreeSet<VersionId> = file_heads.into_values().flatten().collect();
    let active: BTreeMap<VersionId, Input> = active
        .into_iter()
        .map(|(id, input)| (id, input.clone()))
        .collect();
    let protected_conflict_ancestors = conflict_ancestors(&heads, &active);
    Ok(CutVersions {
        heads,
        active,
        protected_conflict_ancestors,
    })
}

fn type_conflict_at_cut(
    input: &Input,
    active: &BTreeMap<VersionId, &Input>,
    identities: &BTreeMap<FileId, ObjectIdentity>,
) -> bool {
    identities
        .get(&input.file)
        .is_some_and(|identity| *identity != input.identity)
        || input
            .parents
            .iter()
            .filter_map(|parent| active.get(parent))
            .any(|parent| {
                parent.identity.namespace_kind != input.identity.namespace_kind
                    || (input.identity.namespace_kind == NamespaceKind::Object
                        && (parent.file != input.file || parent.identity != input.identity))
            })
}

fn require_complete_order(cut: &Cut, processed: &BTreeMap<DeviceId, u64>) -> Result<()> {
    if cut
        .through
        .iter()
        .any(|(device, expected)| processed.get(device).copied().unwrap_or(0) != *expected)
    {
        return Err(invalid("Cut source order does not reach its frontier"));
    }
    Ok(())
}

#[cfg(test)]
pub(in crate::core) fn check_cut_source_completeness(
    tx: &impl TxRead,
    frontier: &[SegmentRef],
) -> Result<()> {
    let cut = Cut::at_frontier(tx, frontier)?;
    versions_and_heads(tx, &cut, &cut.membership(tx)?, None)?;
    Ok(())
}

#[cfg(test)]
mod completeness_tests {
    use super::*;

    #[test]
    fn cut_rejects_identity_and_cross_namespace_parent_conflicts() -> Result<()> {
        let path = ObjectIdentity::path_from_token(crate::core::index::EntryKind::File, [1; 16]);
        let other_path =
            ObjectIdentity::path_from_token(crate::core::index::EntryKind::File, [2; 16]);
        let object = ObjectIdentity::object(b"key")?;
        let other_object = ObjectIdentity::object(b"other")?;
        let make = |id, file, identity: ObjectIdentity, kind, parents| Input {
            id: VersionId([id; 32]),
            file: FileId([file; 16]),
            position: (DeviceId([1; 32]), 1, u32::from(id)),
            identity,
            kind,
            parents,
            body_hash: [0; 32],
            epoch: crate::core::index::KeyEpoch::for_key(&[0; 32]),
            time_ms: 0,
            seen_hint: true,
            units: Vec::new(),
        };
        let parent = make(1, 1, path.clone(), 1, Vec::new());
        let active = BTreeMap::from([(parent.id, &parent)]);
        let identities = BTreeMap::from([(parent.file, path.clone())]);
        assert!(!type_conflict_at_cut(
            &make(2, 1, path, 1, vec![parent.id]),
            &active,
            &identities
        ));
        assert!(type_conflict_at_cut(
            &make(3, 1, other_path, 1, vec![parent.id]),
            &active,
            &identities
        ));
        assert!(type_conflict_at_cut(
            &make(4, 2, object.clone(), 0, vec![parent.id]),
            &active,
            &identities
        ));
        let object_parent = make(5, 3, object, 1, Vec::new());
        let objects = BTreeMap::from([(object_parent.id, &object_parent)]);
        assert!(type_conflict_at_cut(
            &make(6, 4, other_object, 0, vec![object_parent.id]),
            &objects,
            &BTreeMap::new()
        ));
        Ok(())
    }

    #[test]
    fn compaction_keeps_heads_and_direct_parents() -> Result<()> {
        let id = |byte| VersionId([byte; 32]);
        let version = |byte, parents| Input {
            id: id(byte),
            file: FileId([1; 16]),
            position: (DeviceId([1; 32]), 1, u32::from(byte)),
            identity: ObjectIdentity::path_from_token(crate::core::index::EntryKind::File, [1; 16]),
            parents,
            kind: 1,
            body_hash: [0; 32],
            epoch: crate::core::index::KeyEpoch::for_key(&[0; 32]),
            time_ms: 0,
            seen_hint: false,
            units: Vec::new(),
        };
        let cut = CutVersions {
            heads: BTreeSet::from([id(3), id(5)]),
            active: [
                version(1, vec![]),
                version(2, vec![id(1)]),
                version(3, vec![id(2)]),
                version(4, vec![id(1)]),
                version(5, vec![id(4)]),
                version(6, vec![]),
                version(7, vec![]),
            ]
            .into_iter()
            .map(|input| (input.id, input))
            .collect(),
            protected_conflict_ancestors: BTreeSet::new(),
        };
        assert_eq!(
            cut.compacted(
                &BTreeSet::from([id(6), id(8)]),
                &BTreeSet::from([id(7), id(9)]),
                &BTreeSet::new(),
                0,
                0
            ),
            BTreeSet::from([id(1)])
        );
        let mut direct = cut;
        direct.active.get_mut(&id(3)).ok_or(Error::Aborted)?.kind = 0;
        let retired = BTreeSet::from([id(2)]);
        let none = BTreeSet::new();
        assert!(
            !direct
                .compacted(&none, &none, &retired, 11, 10)
                .contains(&id(2))
        );
        direct.heads.remove(&id(5));
        assert!(
            !direct
                .compacted(&none, &none, &retired, 10, 10)
                .contains(&id(2))
        );
        assert!(
            !direct
                .compacted(&none, &none, &none, 11, 10)
                .contains(&id(2))
        );
        assert!(
            !direct
                .compacted(&retired, &none, &retired, 11, 10)
                .contains(&id(2))
        );
        assert!(
            !direct
                .compacted(&none, &retired, &retired, 11, 10)
                .contains(&id(2))
        );
        let result = direct.compacted(&none, &none, &retired, 11, 10);
        assert!(result.contains(&id(2)));
        assert!(!result.contains(&id(3)));
        Ok(())
    }

    #[test]
    fn compaction_policy_uses_inclusive_cutoff_and_ranks_only_unretired_history() {
        let file = FileId([1; 16]);
        let trash = FileId([2; 16]);
        let id = |byte| VersionId([byte; 32]);
        let version = |byte, file: FileId, kind, time_ms| Input {
            id: id(byte),
            file,
            position: (DeviceId([1; 32]), 1, u32::from(byte)),
            identity: ObjectIdentity::path_from_token(
                crate::core::index::EntryKind::File,
                [file.0[0]; 16],
            ),
            parents: Vec::new(),
            kind,
            body_hash: [0; 32],
            epoch: crate::core::index::KeyEpoch::for_key(&[0; 32]),
            time_ms,
            seen_hint: false,
            units: Vec::new(),
        };
        let cut = CutVersions {
            heads: BTreeSet::from([id(5), id(7)]),
            active: [
                version(1, file, 1, 65),
                version(2, file, 1, 70),
                version(3, file, 1, 80),
                version(4, file, 1, 90),
                version(5, file, 1, 95),
                version(6, trash, 1, 20),
                version(7, trash, 0, 75),
            ]
            .into_iter()
            .map(|input| (input.id, input))
            .collect(),
            protected_conflict_ancestors: BTreeSet::new(),
        };
        let policy = RetentionPolicy {
            version_max_age_ms: 10,
            trash_max_age_ms: 25,
            min_versions_per_file: 2,
            ..RetentionPolicy::default()
        };
        let shown = BTreeMap::from([(file, id(5)), (trash, id(7))]);
        let retired = BTreeSet::from([id(5), id(6)]);
        assert_eq!(
            cut.policy_retained(&policy, 100, &shown, &retired),
            BTreeSet::from([id(3), id(4), id(7)])
        );
        let policy = RetentionPolicy {
            min_versions_per_file: 0,
            ..policy
        };
        assert_eq!(
            cut.policy_retained(&policy, 100, &shown, &BTreeSet::new()),
            BTreeSet::from([id(4), id(5), id(6), id(7)])
        );
        assert_eq!(
            cut.policy_retained(&policy, 101, &shown, &BTreeSet::new()),
            BTreeSet::from([id(5)])
        );
    }

    #[test]
    fn compaction_policy_ranks_equal_times_by_descending_version_id() {
        let file = FileId([1; 16]);
        let id = |byte| VersionId([byte; 32]);
        let version = |byte| Input {
            id: id(byte),
            file,
            position: (DeviceId([1; 32]), 1, u32::from(byte)),
            identity: ObjectIdentity::path_from_token(crate::core::index::EntryKind::File, [1; 16]),
            parents: Vec::new(),
            kind: 1,
            body_hash: [0; 32],
            epoch: crate::core::index::KeyEpoch::for_key(&[0; 32]),
            time_ms: 50,
            seen_hint: false,
            units: Vec::new(),
        };
        let cut = CutVersions {
            heads: BTreeSet::from([id(9)]),
            active: [version(1), version(5), version(7), version(9)]
                .into_iter()
                .map(|input| (input.id, input))
                .collect(),
            protected_conflict_ancestors: BTreeSet::new(),
        };
        let policy = RetentionPolicy {
            version_max_age_ms: 10,
            min_versions_per_file: 3,
            ..RetentionPolicy::default()
        };
        let shown = BTreeMap::from([(file, id(9))]);
        // Equal commit times rank the larger VersionId as newer; recover.py
        // has the same case.
        assert_eq!(
            cut.policy_retained(&policy, 100, &shown, &BTreeSet::new()),
            BTreeSet::from([id(5), id(7), id(9)])
        );
    }

    #[test]
    fn source_order_must_reach_every_cut_tip() -> Result<()> {
        let first = DeviceId([1; 32]);
        let second = DeviceId([2; 32]);
        let cut = Cut {
            through: BTreeMap::from([(first, 3), (second, 1)]),
            hashes: BTreeMap::new(),
            predecessor: None,
            boundary: None,
        };
        assert!(require_complete_order(&cut, &BTreeMap::from([(first, 2), (second, 1)])).is_err());
        assert!(require_complete_order(&cut, &BTreeMap::from([(first, 3)])).is_err());
        assert!(require_complete_order(&cut, &BTreeMap::from([(first, 4), (second, 1)])).is_err());
        require_complete_order(&cut, &BTreeMap::from([(first, 3), (second, 1)]))?;
        Ok(())
    }
}

/// Open an exact control event and verify that its position and body match its source.
fn control_event_at(tx: &impl TxRead, key: &[u8]) -> Result<IndexEvent> {
    let position = key
        .get(..44)
        .ok_or_else(|| invalid("Invalid cut control source key"))?;
    let (device, seq) = decode_segment_key(&position[..40])?;
    let ordinal = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&position[40..])?);
    let event = match tx.get_sealed::<IndexEvent>(Table::IndexEvents, position)? {
        Some(event) => event,
        None => tx
            .get_sealed::<IndexEvent>(Table::AuthorityInputs, position)?
            .ok_or_else(|| invalid("Cut control original is missing"))?,
    };
    if event.key() != position {
        return Err(invalid("Cut control source position differs"));
    }
    crate::core::storage::source_index::require_record(tx, &device, seq, ordinal, &event.record)?;
    Ok(event)
}

fn policy_authorized(
    tx: &impl TxRead,
    membership: &MembershipView,
    event: &IndexEvent,
) -> Result<bool> {
    let hash = tx
        .segment_hash(&event.device, event.seq)?
        .ok_or_else(|| invalid("Cut policy source is missing"))?;
    let source = CausalSource::read(
        tx,
        SegmentRef {
            device: event.device,
            seq: event.seq,
            hash,
        },
    )?;
    Ok(membership.admin_at_source(&source, event.ordinal))
}

/// Resolve the retention policy using the unified causal-maxima winner rule
/// (`FORMAT.md §7.4`): causally latest wins; among concurrent policies, largest
/// `committed_epoch_ms`, then largest BLAKE3 of the original record body.
fn select_causal_retention_policy(
    tx: &impl TxRead,
    events: &[IndexEvent],
) -> Result<RetentionPolicy> {
    if events.is_empty() {
        return Ok(RetentionPolicy::default());
    }
    let mut pasts = Vec::with_capacity(events.len());
    for event in events {
        pasts.push(Cut::before_event(tx, event)?);
    }
    let precedes = |earlier: usize, later: usize| {
        if earlier == later {
            return false;
        }
        let a = &events[earlier];
        pasts[later].contains(a.device, a.seq, a.ordinal)
    };
    let mut best: Option<((u64, [u8; 32]), &RetentionPolicy)> = None;
    for (index, event) in events.iter().enumerate() {
        if (0..events.len()).any(|other| precedes(index, other)) {
            continue;
        }
        let IndexRecord::RetentionPolicy(policy) = &event.record else {
            return Err(invalid("Cut policy hint differs from its original"));
        };
        let rank = (
            event.time_ms,
            *blake3::hash(event.record_body.body()).as_bytes(),
        );
        if best.as_ref().is_none_or(|(prev, _)| rank > *prev) {
            best = Some((rank, policy));
        }
    }
    Ok(best.map_or_else(RetentionPolicy::default, |(_, p)| p.clone()))
}

/// Resolve the retention policy from authorized exact sources within the cut.
#[allow(dead_code)]
fn policy_at_cut(
    tx: &impl TxRead,
    cut: &Cut,
    membership: &MembershipView,
) -> Result<RetentionPolicy> {
    let mut sources = Vec::new();
    tx.visit_raw(Table::AuthorIndex, &[], None, |key, _| {
        if key.get(44) != Some(&9) {
            return Ok(());
        }
        let (device, seq) = decode_segment_key(&key[..40])?;
        let ordinal = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&key[40..44])?);
        if cut.contains(device, seq, ordinal) && membership.is_authorized(&device, seq) {
            sources.push(key[..44].to_vec());
        }
        Ok(())
    })?;
    let mut authorized = Vec::new();
    for key in sources {
        let event = control_event_at(tx, &key)?;
        if policy_authorized(tx, membership, &event)? {
            authorized.push(event);
        }
    }
    select_causal_retention_policy(tx, &authorized)
}

pub(super) struct Evaluation {
    confirmed: Option<u64>,
    pub(super) accepted: Vec<VersionId>,
    pub(super) deadline_epoch_ms: u64,
    pub(super) cancelled: bool,
    pub(super) proposal_source: (DeviceId, u64),
    pub(super) proposal_ordinal: u32,
}
#[allow(dead_code)]
pub(super) fn evaluate(
    tx: &impl TxRead,
    cut: &Cut,
    id: RetirementId,
    deadline_override: Option<u64>,
) -> Result<Evaluation> {
    crate::core::storage::source_index::validate_counts(tx)?;
    let membership = cut.membership(tx)?;
    let keys = ControlKeys::read(tx, cut, &membership, Some(id))?;
    evaluate_with_versions(tx, cut, &membership, id, deadline_override, None, &keys)
}

struct RetirementControls {
    confirmed: Option<u64>,
    targets: Vec<VersionId>,
    deadline_epoch_ms: u64,
    cancelled: bool,
    grace_ms: u64,
    local_drop_margin_ms: u64,
    store_gc_delay_ms: u64,
    proposal_source: (DeviceId, u64),
    proposal_ordinal: u32,
}

impl RetirementControls {
    fn deadlines(&self, admitted_epoch_ms: u64) -> crate::core::index::retirement::RetiredVersion {
        let local_drop_epoch_ms = admitted_epoch_ms
            .max(self.deadline_epoch_ms)
            .saturating_add(self.local_drop_margin_ms);
        crate::core::index::retirement::RetiredVersion {
            effect_epoch_ms: self.deadline_epoch_ms,
            local_drop_epoch_ms,
            store_gc_epoch_ms: local_drop_epoch_ms.saturating_add(self.store_gc_delay_ms),
        }
    }
}

/// Search only the certified prefix preceding the decision, even when
/// restoring a historical height after installing a longer proof chain.
pub(in crate::core) fn first_confirmation(
    tx: &impl TxRead,
    predecessor: Option<[u8; 32]>,
    author: DeviceId,
    sequence: u64,
) -> Result<Option<(u64, u64)>> {
    let first = first_anchor(tx, predecessor, |candidate| {
        author_position(candidate, author) >= sequence
    })?;
    Ok(first.map(|candidate| (candidate.height, candidate.finalized_epoch_ms)))
}

fn author_position(candidate: &AnchorCandidate, author: DeviceId) -> u64 {
    let tip = candidate.frontier.iter().find(|tip| tip.device == author);
    tip.map_or(0, |tip| tip.seq)
}

/// The first anchor up to `predecessor` that `reached` accepts. Every anchor after an
/// accepted one must be accepted as well.
fn first_anchor(
    tx: &impl TxRead,
    predecessor: Option<[u8; 32]>,
    reached: impl Fn(&AnchorCandidate) -> bool,
) -> Result<Option<AnchorCandidate>> {
    use crate::core::storage::anchor_archive;
    let Some(head) = anchor_archive::head_header(tx)? else {
        return Ok(None);
    };
    let mut high = match predecessor {
        Some(id) if id == tx.identity()?.trust_anchor.genesis_hash => return Ok(None),
        Some(id) if id != head.hash => anchor_archive::candidate_for_identity(tx, id)?.height,
        _ => head.height,
    };
    let mut low = 1;
    let mut first = None;
    while low <= high {
        let mid = low + (high - low) / 2;
        let candidate = anchor_archive::at_height(tx, mid)?
            .ok_or_else(|| Error::not_found("Proposal confirmation history is pending"))?
            .proof
            .candidate;
        if reached(&candidate) {
            first = Some(candidate);
            high = mid - 1;
        } else if mid == u64::MAX {
            break;
        } else {
            low = mid + 1;
        }
    }
    Ok(first)
}

/// Positions only. Every selected record still goes through control_event_at.
#[derive(Default)]
struct ControlKeys {
    policies: Vec<Vec<u8>>,
    by_proposal: BTreeMap<RetirementId, Vec<Vec<u8>>>,
}

impl ControlKeys {
    fn read(
        tx: &impl TxRead,
        cut: &Cut,
        membership: &MembershipView,
        only: Option<RetirementId>,
    ) -> Result<Self> {
        let mut keys = Self::default();
        tx.visit_raw(Table::AuthorIndex, &[], None, |key, _| {
            if key.len() < 45 || !matches!(key[44], 9 | 11 | 13 | 15) {
                return Ok(());
            }
            let (device, seq) = decode_segment_key(&key[..40])?;
            let ordinal = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&key[40..44])?);
            if !cut.contains(device, seq, ordinal) || !membership.can_write_at(&device, seq) {
                return Ok(());
            }
            if key[44] == 9 {
                keys.policies.push(key.to_vec());
            } else if key.len() == 77 {
                let id = RetirementId(crate::core::helpers::try_bytes_into(&key[45..])?);
                if only.is_none_or(|wanted| wanted == id) {
                    keys.by_proposal.entry(id).or_default().push(key.to_vec());
                }
            }
            Ok(())
        })?;
        Ok(keys)
    }

    fn for_proposal(&self, id: RetirementId) -> impl Iterator<Item = &[u8]> {
        self.by_proposal
            .get(&id)
            .into_iter()
            .flatten()
            .map(Vec::as_slice)
    }
}

fn retirement_controls(
    tx: &impl TxRead,
    cut: &Cut,
    membership: &MembershipView,
    id: RetirementId,
    deadline_override: Option<u64>,
    keys: &ControlKeys,
) -> Result<RetirementControls> {
    let mut submissions: Vec<IndexEvent> = Vec::new();
    let mut policies = Vec::new();
    let mut cancellations = Vec::new();
    let mut positions = keys
        .for_proposal(id)
        .filter(|key| key[44] != 13)
        .chain(keys.policies.iter().map(Vec::as_slice))
        .collect::<Vec<_>>();
    positions.sort_unstable();
    for key in positions {
        let event = control_event_at(tx, key)?;
        match &event.record {
            IndexRecord::Retire {
                id: original,
                pending_since_ms,
                ..
            } if *original == id => {
                if *pending_since_ms != event.time_ms {
                    continue;
                }
                if submissions.first().is_some_and(|first| {
                    first.device != event.device || first.record != event.record
                }) {
                    return Err(invalid("Cut proposal identity has conflicting originals"));
                }
                submissions.push(event);
            }
            IndexRecord::RetentionPolicy(_) => {
                if policy_authorized(tx, membership, &event)? {
                    policies.push(event);
                }
            }
            IndexRecord::CancelRetire { id: original } if *original == id => {
                cancellations.push(event)
            }
            _ => return Err(invalid("Cut control hint differs from its original")),
        }
    }
    // An identical body submitted past the cut of the anchor that settled the earlier
    // one is a new proposal. A device that joined later may hold only the new one
    // (`FORMAT.md §7.5`). `positions` put the submissions in author order.
    let mut submissions = submissions.into_iter().peekable();
    let (proposal, policy, confirmation, deadline) = loop {
        let proposal = submissions
            .next()
            .ok_or_else(|| Error::not_found("authenticated retirement proposal"))?;
        let own_past = Cut::before_event(tx, &proposal)?;
        let causal_policies: Vec<IndexEvent> = policies
            .iter()
            .filter(|p| own_past.contains(p.device, p.seq, p.ordinal))
            .cloned()
            .collect();
        let policy = select_causal_retention_policy(tx, &causal_policies)?;
        let confirmation = first_confirmation(tx, cut.predecessor, proposal.device, proposal.seq)?;
        let deadline = confirmation.map_or(u64::MAX, |(_, start)| {
            start.saturating_add(policy.effective_grace_ms())
        });
        if submissions.peek().is_some()
            && let Some((confirmed, _)) = confirmation
            && let Some(settling) = first_anchor(tx, cut.predecessor, |candidate| {
                candidate.height > confirmed && candidate.finalized_epoch_ms >= deadline
            })?
        {
            let settled = author_position(&settling, proposal.device);
            while submissions.next_if(|next| next.seq <= settled).is_some() {}
            if submissions.peek().is_some() {
                continue;
            }
        }
        let deadline = deadline_override.unwrap_or(deadline);
        break (proposal, policy, confirmation, deadline);
    };
    let mut cancelled = false;
    for cancellation in cancellations {
        let past = Cut::before_event(tx, &cancellation)?;
        cancelled |= past.contains(proposal.device, proposal.seq, proposal.ordinal);
    }
    let proposal_source = (proposal.device, proposal.seq);
    let proposal_ordinal = proposal.ordinal;
    let IndexRecord::Retire { targets, .. } = proposal.record else {
        return Err(invalid("Cut proposal kind differs"));
    };
    let targets = targets
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    Ok(RetirementControls {
        confirmed: confirmation.map(|(height, _)| height),
        targets,
        deadline_epoch_ms: deadline,
        cancelled,
        grace_ms: policy.effective_grace_ms(),
        local_drop_margin_ms: policy.local_drop_margin_ms,
        store_gc_delay_ms: policy.store_gc_delay_ms,
        proposal_source,
        proposal_ordinal,
    })
}

/// The submission of `row` that is the current proposal in everything this device
/// has applied, and whether it is cancelled (`FORMAT.md §7.5`).
pub(in crate::core) fn current_proposal(
    tx: &impl TxRead,
    mut row: crate::core::index::retirement::Retirement,
) -> Result<(crate::core::index::retirement::Retirement, bool)> {
    let mut frontier = Vec::new();
    for (device, state) in tx.all_frontiers()? {
        if state.applied_seq != 0 {
            let hash = tx.segment_hash(&device, state.applied_seq)?;
            frontier.push(SegmentRef {
                device,
                seq: state.applied_seq,
                hash: hash.unwrap_or(state.hash),
            });
        }
    }
    let cut = Cut::at_frontier(tx, &frontier)?;
    let membership = cut.membership(tx)?;
    let keys = ControlKeys::read(tx, &cut, &membership, Some(row.id))?;
    let controls = retirement_controls(tx, &cut, &membership, row.id, None, &keys)?;
    row.seq = controls.proposal_source.1;
    row.grace_ms = controls.grace_ms;
    row.local_drop_margin_ms = controls.local_drop_margin_ms;
    row.store_gc_delay_ms = controls.store_gc_delay_ms;
    Ok((row, controls.cancelled))
}

fn evaluate_with_versions(
    tx: &impl TxRead,
    cut: &Cut,
    membership: &MembershipView,
    id: RetirementId,
    deadline_override: Option<u64>,
    versions: Option<&CutVersions>,
    keys: &ControlKeys,
) -> Result<Evaluation> {
    let controls = retirement_controls(tx, cut, membership, id, deadline_override, keys)?;
    let reconstructed;
    let versions = if let Some(versions) = versions {
        versions
    } else {
        reconstructed = versions_and_heads(tx, cut, membership, None)?;
        &reconstructed
    };
    let accepted = if controls.cancelled {
        Vec::new()
    } else {
        controls
            .targets
            .iter()
            .copied()
            .filter(|id| {
                versions.active.contains_key(id)
                    && !versions.heads.contains(id)
                    && !versions.protected_conflict_ancestors.contains(id)
            })
            .collect()
    };
    Ok(Evaluation {
        confirmed: controls.confirmed,
        accepted,
        deadline_epoch_ms: controls.deadline_epoch_ms,
        cancelled: controls.cancelled,
        proposal_source: controls.proposal_source,
        proposal_ordinal: controls.proposal_ordinal,
    })
}

/// Derive local retention deadlines from the policy in the proposal's causal past.
#[allow(dead_code)]
pub(in crate::core) fn deadlines_at_anchor(
    tx: &impl TxRead,
    frontier: &[SegmentRef],
    id: RetirementId,
    finalized_epoch_ms: u64,
    admitted_epoch_ms: u64,
) -> Result<Option<crate::core::index::retirement::RetiredVersion>> {
    crate::core::storage::source_index::validate_counts(tx)?;
    let cut = Cut::at_frontier(tx, frontier)?;
    let membership = cut.membership(tx)?;
    let keys = ControlKeys::read(tx, &cut, &membership, Some(id))?;
    let controls = retirement_controls(tx, &cut, &membership, id, None, &keys)?;
    Ok((controls.confirmed.is_some()
        && !controls.cancelled
        && controls.deadline_epoch_ms <= finalized_epoch_ms)
        .then(|| controls.deadlines(admitted_epoch_ms)))
}

/// Whether `proposal` was already judged at or before `previous_anchor`
/// under Format-1 single-shot retirement (`FORMAT.md §7.5`).
fn already_judged_before(
    tx: &impl TxRead,
    previous_anchor: Option<[u8; 32]>,
    confirmed_height: u64,
    deadline_epoch_ms: u64,
) -> Result<bool> {
    let Some(prev_id) = previous_anchor else {
        return Ok(false);
    };
    if prev_id == tx.identity()?.trust_anchor.genesis_hash {
        return Ok(false);
    }
    let prev = crate::core::storage::anchor_archive::candidate_for_identity(tx, prev_id)?;
    Ok(prev.height > confirmed_height && prev.finalized_epoch_ms >= deadline_epoch_ms)
}

/// Compute finalizable targets from one authenticated anchor cut, including
/// cancellations anywhere inside that cut.
#[allow(dead_code)]
pub(in crate::core) fn evaluate_anchor(
    tx: &impl TxRead,
    frontier: &[SegmentRef],
    id: RetirementId,
    finalized_epoch_ms: u64,
) -> Result<Option<Vec<VersionId>>> {
    Ok(decision_at_anchor(tx, frontier, id, finalized_epoch_ms)?.map(|(targets, _)| targets))
}

/// Preserve cancellation separately from an empty set of protected targets.
#[allow(dead_code)]
pub(in crate::core) fn decision_at_anchor(
    tx: &impl TxRead,
    frontier: &[SegmentRef],
    id: RetirementId,
    finalized_epoch_ms: u64,
) -> Result<Option<(Vec<VersionId>, bool)>> {
    decision_at_anchor_with_archive(tx, frontier, id, finalized_epoch_ms, None)
}

pub(in crate::core) fn decision_at_anchor_with_archive(
    tx: &impl TxRead,
    frontier: &[SegmentRef],
    id: RetirementId,
    finalized_epoch_ms: u64,
    archive: Option<ArchivedOriginal<'_>>,
) -> Result<Option<(Vec<VersionId>, bool)>> {
    let cut = Cut::at_frontier(tx, frontier)?;
    let membership = cut.membership(tx)?;
    let keys = ControlKeys::read(tx, &cut, &membership, Some(id))?;
    let versions = versions_and_heads(tx, &cut, &membership, archive)?;
    decision_at_cut(
        tx,
        &cut,
        &membership,
        id,
        finalized_epoch_ms,
        Some(&versions),
        &keys,
    )
}

fn decision_at_cut(
    tx: &impl TxRead,
    cut: &Cut,
    membership: &MembershipView,
    id: RetirementId,
    finalized_epoch_ms: u64,
    versions: Option<&CutVersions>,
    keys: &ControlKeys,
) -> Result<Option<(Vec<VersionId>, bool)>> {
    let evaluation = evaluate_with_versions(tx, cut, membership, id, None, versions, keys)?;
    let Some(confirmed_height) = evaluation.confirmed else {
        return Ok(None);
    };
    if evaluation.deadline_epoch_ms > finalized_epoch_ms
        || already_judged_before(
            tx,
            cut.predecessor,
            confirmed_height,
            evaluation.deadline_epoch_ms,
        )?
    {
        return Ok(None);
    }
    let mut cancelled = evaluation.cancelled;
    let mut accepted = evaluation.accepted.into_iter().collect::<BTreeSet<_>>();
    for key in keys.for_proposal(id).filter(|key| key[44] == 15) {
        let event = control_event_at(tx, key)?;
        match &event.record {
            IndexRecord::CancelRetire { id: original } if *original == id => {
                let past = Cut::before_event(tx, &event)?;
                if past.contains(
                    evaluation.proposal_source.0,
                    evaluation.proposal_source.1,
                    evaluation.proposal_ordinal,
                ) {
                    cancelled = true;
                    accepted.clear();
                }
            }
            _ => {
                return Err(invalid(
                    "Anchor retirement control hint differs from original",
                ));
            }
        }
    }
    Ok(Some((accepted.into_iter().collect(), cancelled)))
}

/// Discover proposals from the same authenticated sources for finalization and compaction.
fn proposal_ids_at_cut(
    tx: &impl TxRead,
    cut: &Cut,
    membership: &MembershipView,
) -> Result<BTreeSet<RetirementId>> {
    let mut proposals = BTreeSet::new();
    let mut proposal_keys = Vec::new();
    tx.visit_raw(Table::AuthorIndex, &[], None, |key, _| {
        if key.len() != 77 || key[44] != 11 {
            return Ok(());
        }
        let device = DeviceId(crate::core::helpers::try_bytes_into(&key[..32])?);
        let seq = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key[32..40])?);
        let ordinal = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&key[40..44])?);
        if !cut.contains(device, seq, ordinal) || !membership.can_write_at(&device, seq) {
            return Ok(());
        }
        proposal_keys.push(key.to_vec());
        Ok(())
    })?;
    for key in proposal_keys {
        let event = control_event_at(tx, &key)?;
        let IndexRecord::Retire { id, .. } = &event.record else {
            return Err(invalid(
                "Anchor retirement proposal hint differs from original",
            ));
        };
        if id.0 != key[45..] {
            return Err(invalid("Anchor retirement proposal identity differs"));
        }
        proposals.insert(*id);
    }
    Ok(proposals)
}

/// Enumerate the retirement selections whose grace has elapsed at a verified cut.
#[allow(dead_code)]
pub(in crate::core) fn selections_at_anchor(
    tx: &impl TxRead,
    frontier: &[SegmentRef],
    finalized_epoch_ms: u64,
    previous_anchor: [u8; 32],
) -> Result<Vec<(RetirementId, Vec<VersionId>)>> {
    selections_at_anchor_with_versions(
        tx,
        frontier,
        finalized_epoch_ms,
        previous_anchor,
        None,
        None,
        None,
    )
}

pub(in crate::core) fn selections_at_anchor_with_archive(
    tx: &impl TxRead,
    frontier: &[SegmentRef],
    finalized_epoch_ms: u64,
    previous_anchor: [u8; 32],
    archive: ArchivedOriginal<'_>,
    cache: Option<&mut FrozenMembershipCache>,
) -> Result<Vec<(RetirementId, Vec<VersionId>)>> {
    selections_at_anchor_with_versions(
        tx,
        frontier,
        finalized_epoch_ms,
        previous_anchor,
        None,
        Some(archive),
        cache,
    )
}

fn selections_at_anchor_with_versions(
    tx: &impl TxRead,
    frontier: &[SegmentRef],
    finalized_epoch_ms: u64,
    previous_anchor: [u8; 32],
    versions: Option<&CutVersions>,
    archive: Option<ArchivedOriginal<'_>>,
    cache: Option<&mut FrozenMembershipCache>,
) -> Result<Vec<(RetirementId, Vec<VersionId>)>> {
    crate::core::storage::source_index::validate_counts(tx)?;
    let mut cut = Cut::at_frontier(tx, frontier)?;
    cut.predecessor = Some(previous_anchor);
    for prior in crate::core::storage::anchor_archive::frontier_for_anchor(tx, previous_anchor)? {
        let tip = frontier
            .iter()
            .find(|tip| tip.device == prior.device)
            .ok_or_else(|| invalid("Retirement cut omits an anchored author"))?;
        if tip.seq < prior.seq
            || (tip.seq == prior.seq && tip.hash != prior.hash)
            || tx
                .segment_hash(&prior.device, prior.seq)?
                .is_some_and(|hash| hash != prior.hash)
        {
            return Err(invalid("Retirement cut does not extend its predecessor"));
        }
    }
    let membership = cut.membership_cached(tx, cache)?;
    let proposals = proposal_ids_at_cut(tx, &cut, &membership)?;
    if proposals.is_empty() {
        return Ok(Vec::new());
    }
    let keys = ControlKeys::read(tx, &cut, &membership, None)?;
    let mut reconstructed = None;
    let mut result = Vec::new();
    for id in proposals {
        if versions.is_none() && reconstructed.is_none() {
            reconstructed = Some(versions_and_heads(tx, &cut, &membership, archive)?);
        }
        if let Some((targets, _)) = decision_at_cut(
            tx,
            &cut,
            &membership,
            id,
            finalized_epoch_ms,
            versions.or(reconstructed.as_ref()),
            &keys,
        )? {
            if !targets.is_empty() {
                result.push((id, targets));
            }
        }
    }
    Ok(result)
}

/// Reconstruct retained version identities at a cut, without creating a root.
#[allow(dead_code)]
pub(in crate::core) fn retained_version_ids_at_anchor(
    tx: &impl TxRead,
    frontier: &[SegmentRef],
    finalized_epoch_ms: u64,
    previous_anchor: [u8; 32],
) -> Result<BTreeSet<VersionId>> {
    Ok(versions_at_anchor(tx, frontier, finalized_epoch_ms, previous_anchor)?.1)
}

/// Positions inside `base_anchor`'s cut of the proposals that no anchor up to
/// `base_anchor` has judged under Format-1 single-shot retirement, and of the
/// cancellations that follow one of them (`FORMAT.md §6.4 / §7.5`).
///
/// A device that joined from a checkpoint holds every such proposal, while one judged
/// before that checkpoint's base was omitted from it. A proposal this fully applied
/// cut does not hold is therefore settled, whether or not the device ever saw it.
/// Positions tell a pending proposal from a settled one with the identical body.
pub(in crate::core) fn pending_retirements_at_anchor(
    tx: &impl TxRead,
    base_anchor: [u8; 32],
) -> Result<BTreeSet<Position>> {
    if base_anchor == tx.identity()?.trust_anchor.genesis_hash {
        return Ok(BTreeSet::new());
    }
    let base = crate::core::storage::anchor_archive::candidate_for_identity(tx, base_anchor)?;
    let mut cut = Cut::at_frontier(tx, &base.frontier)?;
    cut.predecessor = Some(base_anchor);
    // A proposal its author was not permitted to make is never judged.
    let mut pending: BTreeMap<RetirementId, BTreeSet<Position>> = BTreeMap::new();
    let mut cancellations = Vec::new();
    tx.visit_raw(Table::AuthorIndex, &[], None, |key, _| {
        if key.len() == 77 && matches!(key[44], 11 | 15) {
            let (device, seq) = decode_segment_key(&key[..40])?;
            let ordinal = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&key[40..44])?);
            if cut.contains(device, seq, ordinal) {
                let id = RetirementId(crate::core::helpers::try_bytes_into(&key[45..])?);
                if key[44] == 11 {
                    let position = (device, seq, ordinal);
                    pending.entry(id).or_default().insert(position);
                } else {
                    cancellations.push((id, key.to_vec()));
                }
            }
        }
        Ok(())
    })?;
    if pending.is_empty() {
        return Ok(BTreeSet::new());
    }
    let membership = cut.membership(tx)?;
    let proposals = proposal_ids_at_cut(tx, &cut, &membership)?;
    let keys = ControlKeys::read(tx, &cut, &membership, None)?;
    for id in proposals {
        let controls = retirement_controls(tx, &cut, &membership, id, None, &keys)?;
        let judged = controls.confirmed.is_some_and(|confirmed_height| {
            base.height > confirmed_height && base.finalized_epoch_ms >= controls.deadline_epoch_ms
        });
        let (device, seq) = controls.proposal_source;
        let current = (device, seq, controls.proposal_ordinal);
        if let Some(positions) = pending.get_mut(&id) {
            positions.retain(|position| {
                !membership.can_write_at(&position.0, position.1)
                    || (!judged && *position >= current)
            });
        }
    }
    let mut kept: BTreeSet<Position> = pending.values().flatten().copied().collect();
    for (id, key) in cancellations {
        let Some(proposals) = pending.get(&id).filter(|positions| !positions.is_empty()) else {
            continue;
        };
        let event = control_event_at(tx, &key)?;
        let past = Cut::before_event(tx, &event)?;
        if proposals
            .iter()
            .any(|(device, seq, ordinal)| past.contains(*device, *seq, *ordinal))
        {
            kept.insert((event.device, event.seq, event.ordinal));
        }
    }
    Ok(kept)
}

/// Complete anchor compaction projection (`FORMAT.md §7.6`).
pub(in crate::core) struct AnchorCompaction {
    /// All un-superseded conflict heads per active file (`head_bitmap_pages`).
    pub(in crate::core) heads: Vec<(FileId, ShownSource)>,
    /// Compacted versions, either the current delta or the cumulative witness.
    pub(in crate::core) compacted:
        BTreeMap<VersionId, crate::core::index::finality::retained_state::CompactedVersion>,
}

/// Project the state and compacted identities from the same authenticated frontier.
pub(in crate::core) fn compaction_at_anchor(
    tx: &impl TxRead,
    frontier: &[SegmentRef],
    finalized_epoch_ms: u64,
    previous_anchor: [u8; 32],
    archive: ArchivedOriginal<'_>,
) -> Result<AnchorCompaction> {
    let mut state =
        compaction_delta_at_anchor(tx, frontier, finalized_epoch_ms, previous_anchor, archive)?;
    crate::core::storage::anchor_archive::visit_compacted_version_entries(
        tx,
        previous_anchor,
        |entry| {
            if state.compacted.insert(entry.id, entry).is_some() {
                return Err(invalid("Duplicate compacted version"));
            }
            Ok(())
        },
    )?;
    Ok(state)
}

/// Proposal construction carries previous generations by reference. Only
/// verification needs to materialize the cumulative witness.
pub(in crate::core) fn compaction_delta_at_anchor(
    tx: &impl TxRead,
    frontier: &[SegmentRef],
    finalized_epoch_ms: u64,
    previous_anchor: [u8; 32],
    archive: ArchivedOriginal<'_>,
) -> Result<AnchorCompaction> {
    let mut cut = Cut::at_frontier(tx, frontier)?;
    cut.predecessor = Some(previous_anchor);
    let membership = cut.membership(tx)?;
    if let Some(heads) =
        originals::independent_heads(tx, &cut, &membership, archive, previous_anchor)?
    {
        policy_at_cut(tx, &cut, &membership)?;
        crate::core::storage::anchor_retirements::all_from(tx, previous_anchor)?;
        if !selections_at_anchor_with_versions(
            tx,
            frontier,
            finalized_epoch_ms,
            previous_anchor,
            None,
            None,
            None,
        )?
        .is_empty()
        {
            return Err(invalid(
                "Unexpected retirement selection without a proposal",
            ));
        }
        let compacted = BTreeMap::new();
        #[cfg(test)]
        {
            let reference =
                graph_compaction(tx, frontier, finalized_epoch_ms, previous_anchor, archive)?;
            assert_eq!(heads, reference.heads);
            assert_eq!(compacted, reference.compacted);
        }
        return Ok(AnchorCompaction { heads, compacted });
    }
    graph_compaction(tx, frontier, finalized_epoch_ms, previous_anchor, archive)
}

fn graph_compaction(
    tx: &impl TxRead,
    frontier: &[SegmentRef],
    finalized_epoch_ms: u64,
    previous_anchor: [u8; 32],
    archive: ArchivedOriginal<'_>,
) -> Result<AnchorCompaction> {
    let mut cut = Cut::at_frontier(tx, frontier)?;
    cut.predecessor = Some(previous_anchor);
    let membership = cut.membership(tx)?;
    let versions = versions_and_heads(tx, &cut, &membership, Some(archive))?;
    let policy = policy_at_cut(tx, &cut, &membership)?;
    let mut checked_sources = BTreeSet::new();
    for id in &versions.heads {
        let (device, seq, _) = versions.active[id].position;
        if checked_sources.insert((device, seq)) {
            crate::core::storage::source_clocks::at(tx, device, seq)?;
        }
    }
    let mut compacted = BTreeMap::new();
    for (_, targets) in selections_at_anchor_with_versions(
        tx,
        frontier,
        finalized_epoch_ms,
        previous_anchor,
        Some(&versions),
        None,
        None,
    )? {
        for target in targets {
            let input = versions.active.get(&target).ok_or_else(|| {
                invalid("Newly compacted version is missing from cut active versions")
            })?;
            let entry_kind = if matches!(input.kind, 2 | 3) {
                crate::core::index::EntryKind::Directory
            } else {
                crate::core::index::EntryKind::File
            };
            let class =
                crate::core::index::finality::retained_state::CompactedEntryClass::from_record(
                    input.identity.namespace_kind,
                    entry_kind,
                )?;
            compacted.insert(
                target,
                crate::core::index::finality::retained_state::CompactedVersion {
                    id: target,
                    file: input.file,
                    class,
                },
            );
        }
    }
    // Format 1 §7.6: `head_bitmap_pages` marks ALL un-superseded conflict heads
    // per active `FileId`.
    let mut heads: Vec<(FileId, ShownSource)> = versions
        .heads
        .iter()
        .map(|&id| {
            let input = &versions.active[&id];
            (
                input.file,
                ShownSource {
                    id,
                    position: input.position,
                    epoch: input.epoch,
                    time_ms: input.time_ms,
                    body_hash: input.body_hash,
                },
            )
        })
        .collect();
    heads.sort_unstable_by_key(|(file, source)| (*file, source.id));
    let _ = policy;
    Ok(AnchorCompaction { heads, compacted })
}

/// The versions inside a cut, and those of them still retained once the
/// retirements finalized earlier and by this candidate count as finalized.
pub(in crate::core) fn versions_at_anchor(
    tx: &impl TxRead,
    frontier: &[SegmentRef],
    finalized_epoch_ms: u64,
    previous_anchor: [u8; 32],
) -> Result<(BTreeSet<VersionId>, BTreeSet<VersionId>)> {
    let (in_cut, retained) =
        retained_units_at_anchor(tx, frontier, finalized_epoch_ms, previous_anchor, None)?;
    Ok((in_cut, retained.into_keys().collect()))
}

/// The versions inside a cut, and those of them still retained with the unit
/// hashes their records list.
pub(in crate::core) fn retained_units_at_anchor(
    tx: &impl TxRead,
    frontier: &[SegmentRef],
    finalized_epoch_ms: u64,
    previous_anchor: [u8; 32],
    archive: Option<ArchivedOriginal<'_>>,
) -> Result<(BTreeSet<VersionId>, BTreeMap<VersionId, Vec<[u8; 32]>>)> {
    let (versions, retained) =
        unit_retention_at_anchor(tx, frontier, finalized_epoch_ms, previous_anchor, archive)?;
    let in_cut = versions.keys().copied().collect();
    let units = versions
        .into_iter()
        .filter(|(id, _)| retained.contains(id))
        .map(|(id, (_, units))| (id, units))
        .collect();
    Ok((in_cut, units))
}

/// Every version inside a cut with its file and the unit hashes its record
/// lists, and those of them still retained. The file comes from the cut, so
/// a device that no longer holds the version locally still has it.
pub(in crate::core) fn unit_retention_at_anchor(
    tx: &impl TxRead,
    frontier: &[SegmentRef],
    finalized_epoch_ms: u64,
    previous_anchor: [u8; 32],
    archive: Option<ArchivedOriginal<'_>>,
) -> Result<(
    BTreeMap<VersionId, (FileId, Vec<[u8; 32]>)>,
    BTreeSet<VersionId>,
)> {
    let mut cut = Cut::at_frontier(tx, frontier)?;
    cut.predecessor = Some(previous_anchor);
    let versions = versions_and_heads(tx, &cut, &cut.membership(tx)?, archive)?;
    let mut retained = versions.active.keys().copied().collect::<BTreeSet<_>>();
    for selection in
        crate::core::storage::anchor_retirements::all_from(tx, previous_anchor)?.into_values()
    {
        for target in selection.targets {
            retained.remove(&target);
        }
    }
    for (_, targets) in selections_at_anchor_with_versions(
        tx,
        frontier,
        finalized_epoch_ms,
        previous_anchor,
        Some(&versions),
        None,
        None,
    )? {
        for target in targets {
            retained.remove(&target);
        }
    }
    let units = versions
        .active
        .into_iter()
        .map(|(id, input)| (id, (input.file, input.units)))
        .collect();
    Ok((units, retained))
}

/// Identify direct edges from retained versions to active versions removed by
/// finalization. These edges are inputs to anchor-state construction, not an
/// anchor-state representation or a retained-root commitment.
#[allow(dead_code)]
pub(in crate::core) fn retained_retired_parent_edges_at_anchor(
    tx: &impl TxRead,
    frontier: &[SegmentRef],
    finalized_epoch_ms: u64,
    previous_anchor: [u8; 32],
) -> Result<BTreeSet<(VersionId, VersionId)>> {
    let cut = Cut::at_frontier(tx, frontier)?;
    let active = versions_and_heads(tx, &cut, &cut.membership(tx)?, None)?.active;
    let retained =
        retained_version_ids_at_anchor(tx, frontier, finalized_epoch_ms, previous_anchor)?;
    Ok(active
        .iter()
        .filter(|(id, _)| retained.contains(*id))
        .flat_map(|(id, input)| {
            input
                .parents
                .iter()
                .filter(|parent| active.contains_key(*parent) && !retained.contains(*parent))
                .map(move |parent| (*id, *parent))
        })
        .collect())
}

/// Build complete local finalization results for one authenticated cut.
#[allow(dead_code)]
pub(in crate::core) fn finalizations_at_anchor(
    tx: &impl TxRead,
    frontier: &[SegmentRef],
    finalized_epoch_ms: u64,
    admitted_epoch_ms: u64,
    previous_anchor: [u8; 32],
) -> Result<Vec<FinalizedRetirement>> {
    let selections = selections_at_anchor(tx, frontier, finalized_epoch_ms, previous_anchor)?;
    finalizations_from_verified_selections(
        tx,
        frontier,
        finalized_epoch_ms,
        admitted_epoch_ms,
        previous_anchor,
        selections,
    )
}

/// Restore local bookkeeping for selections authenticated by a verified anchor.
/// The caller must verify the selection list against the anchor's retained root.
pub(in crate::core) fn finalizations_from_verified_selections(
    tx: &impl TxRead,
    frontier: &[SegmentRef],
    finalized_epoch_ms: u64,
    admitted_epoch_ms: u64,
    previous_anchor: [u8; 32],
    selections: Vec<(RetirementId, Vec<VersionId>)>,
) -> Result<Vec<FinalizedRetirement>> {
    let mut cut = Cut::at_frontier(tx, frontier)?;
    cut.predecessor = Some(previous_anchor);
    let membership = cut.membership(tx)?;
    if selections.is_empty() {
        return Ok(Vec::new());
    }
    let keys = ControlKeys::read(tx, &cut, &membership, None)?;
    selections
        .into_iter()
        .map(|(proposal, targets)| {
            let controls = retirement_controls(tx, &cut, &membership, proposal, None, &keys)?;
            if controls.confirmed.is_none()
                || controls.cancelled
                || controls.deadline_epoch_ms > finalized_epoch_ms
                || targets.is_empty()
                || targets.windows(2).any(|pair| pair[0] >= pair[1])
                || targets
                    .iter()
                    .any(|target| controls.targets.binary_search(target).is_err())
            {
                return Err(invalid("Invalid verified retirement selection"));
            }
            Ok(FinalizedRetirement {
                proposal,
                cancelled: false,
                deadlines: controls.deadlines(admitted_epoch_ms),
                targets,
            })
        })
        .collect()
}
