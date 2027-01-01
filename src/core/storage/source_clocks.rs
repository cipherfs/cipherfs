//! Sealed acceleration of exact signed causal past; no shared authority is minted here.

use super::metadata_store::{Table, TxRead, WriteTx, segment_key};
use crate::core::index::{
    DeviceId, Segment, SegmentAuthority, SegmentRef, authority, causality, segment,
};
use crate::core::wire::{WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;

const PREFIX: &[u8] = b"source-clock/v1/";
const PROOF_TIP_PREFIX: &[u8] = b"proof-source-tip/v1/";

pub(in crate::core) fn key(device: DeviceId, seq: u64) -> Vec<u8> {
    [PREFIX, device.0.as_slice(), seq.to_be_bytes().as_slice()].concat()
}

pub(in crate::core) fn is_clock_key_for(row_key: &[u8], device: DeviceId, seq: u64) -> bool {
    row_key == key(device, seq)
}

#[cfg(test)]
pub(in crate::core) fn reset_fresh_genesis_clock(tx: &WriteTx<'_>, device: DeviceId) -> Result<()> {
    tx.remove_raw(Table::Settings, &key(device, 1))
}
fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}

#[derive(PartialEq, Eq)]
struct Clock {
    base: crate::core::index::SourceBase,
    hash: [u8; 32],
    frontier: Vec<SegmentRef>,
    authority: SegmentAuthority,
    carries_authority: bool,
}

struct ProofTip(SegmentRef);
impl WireValue for ProofTip {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        if self.0.seq == 0 {
            return Err(invalid("Proof source tip sequence is zero"));
        }
        Ok(crate::core::wire::index::segment_ref_to_proto(&self.0).encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let p: crate::core::wire::generated::SegmentRef = crate::core::wire::decode_message(bytes)?;
        let result = Self(crate::core::wire::index::segment_ref_from_proto(&p)?);
        result.encode_wire()?;
        Ok(result)
    }
}
impl WireValue for Clock {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        causality::validate_complete(&self.frontier)?;
        if self.authority.carries_authority_flag()? != self.carries_authority {
            return Err(invalid(
                "Source clock carries_authority disagrees with sequence",
            ));
        }
        let base_anchor = match self.base {
            crate::core::index::SourceBase::Genesis => None,
            crate::core::index::SourceBase::Anchor(hash) => {
                Some(crate::core::wire::index::digest_to_proto(&hash))
            }
        };
        Ok(pb::LocalSourceClock {
            source_hash: self.hash.to_vec(),
            base_anchor,
            author_list: self
                .frontier
                .iter()
                .map(crate::core::wire::index::segment_ref_to_proto)
                .collect(),
            authority: Some(self.authority.to_proto()?),
        }
        .encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value: pb::LocalSourceClock = crate::core::wire::decode_message(bytes)?;
        let frontier = value
            .author_list
            .iter()
            .map(crate::core::wire::index::segment_ref_from_proto)
            .collect::<Result<Vec<_>>>()?;
        causality::validate_complete(&frontier)?;
        let base = match value.base_anchor.as_ref() {
            None => crate::core::index::SourceBase::Genesis,
            Some(digest) => crate::core::index::SourceBase::Anchor(
                crate::core::wire::index::digest_from_proto(digest)?,
            ),
        };
        let authority = SegmentAuthority::from_proto(crate::core::wire::required(
            value.authority.as_ref(),
            "source authority context",
        )?)?;
        let carries_authority = authority.carries_authority_flag()?;
        Ok(Self {
            base,
            authority,
            carries_authority,
            hash: crate::core::helpers::try_bytes_into(&value.source_hash)?,
            frontier,
        })
    }
}

/// A point read whose sealed source identity must match its permanent signed position.
fn read_clock(tx: &impl TxRead, reference: SegmentRef) -> Result<Clock> {
    let row = tx
        .get_sealed::<Clock>(Table::Settings, &key(reference.device, reference.seq))?
        .ok_or_else(|| invalid("Authenticated source clock is missing"))?;
    if row.hash != reference.hash {
        return Err(invalid("Authenticated source clock identity differs"));
    }
    let identity = tx.identity()?;
    match row.base {
        crate::core::index::SourceBase::Anchor(base)
            if base != identity.trust_anchor.genesis_hash =>
        {
            if reference.device == identity.trust_anchor.genesis_device && reference.seq == 1 {
                return Err(invalid("Genesis cannot use an admitted anchor base"));
            }
            let cut = base_cut(tx, row.base, reference)?;
            if !causality::covers_all(&row.frontier, &cut.frontier)? {
                return Err(invalid("Source clock omits its admitted anchor's past"));
            }
        }
        _ => row
            .base
            .verify_position(identity.vault_id, reference, &identity.trust_anchor)?,
    }
    row.authority
        .validate(reference.device, reference.seq, row.carries_authority)?;
    authority::validate_frontier(&row.authority, &row.frontier)?;
    if row
        .frontier
        .iter()
        .any(|parent| parent.device == reference.device && parent.seq >= reference.seq)
    {
        return Err(invalid(
            "Cached source clock includes its current or future author position",
        ));
    }
    let native = tx.segment_hash(&reference.device, reference.seq)?;
    if let Some(hash) = native {
        if hash != reference.hash {
            return Err(invalid("Source clock disagrees with permanent author hash"));
        }
    } else {
        let proof = tx
            .get_plain::<Vec<u8>>(
                Table::BootstrapSources,
                &segment_key(&reference.device, reference.seq),
            )?
            .ok_or_else(|| invalid("Source clock has no original signed position"))?;
        if segment::segment_hash(&proof) != reference.hash {
            return Err(invalid("Source clock disagrees with authority proof hash"));
        }
    }
    Ok(row)
}

pub(in crate::core) fn read(tx: &impl TxRead, reference: SegmentRef) -> Result<Vec<SegmentRef>> {
    Ok(read_clock(tx, reference)?.frontier)
}

pub(in crate::core) fn authority_context(
    tx: &impl TxRead,
    reference: SegmentRef,
) -> Result<SegmentAuthority> {
    Ok(read_clock(tx, reference)?.authority)
}

pub(in crate::core) fn carries_authority(tx: &impl TxRead, reference: SegmentRef) -> Result<bool> {
    Ok(read_clock(tx, reference)?.carries_authority)
}

pub(in crate::core) fn base_context(
    tx: &impl TxRead,
    reference: SegmentRef,
) -> Result<crate::core::index::SourceBase> {
    Ok(read_clock(tx, reference)?.base)
}

/// Permission tips known after `position`: its own carrier or predecessor
/// joined with its complete foreign tips.
pub(in crate::core) fn authority_frontier(
    tx: &impl TxRead,
    position: SegmentRef,
) -> Result<Vec<crate::core::index::AuthorityRef>> {
    let row = read_clock(tx, position)?;
    row.authority.after(position, row.carries_authority)
}

/// The complete cut of a signed base: empty for genesis, otherwise the
/// admitted anchor's cut, or the staged base of a bootstrap proof original.
/// A base that is neither is not yet known; the caller waits for it.
pub(in crate::core) fn base_cut(
    tx: &impl TxRead,
    base: crate::core::index::SourceBase,
    source: SegmentRef,
) -> Result<crate::core::index::BaseCut> {
    let genesis = tx.identity()?.trust_anchor.genesis_hash;
    match base {
        crate::core::index::SourceBase::Genesis => Ok(Default::default()),
        crate::core::index::SourceBase::Anchor(anchor) if anchor == genesis => {
            Ok(Default::default())
        }
        crate::core::index::SourceBase::Anchor(anchor) => {
            match super::anchor_archive::staged_proof_cut(tx, anchor, source)? {
                Some(cut) => Ok(cut),
                None => super::anchor_archive::cut_for_anchor(tx, anchor),
            }
        }
    }
}

/// The complete past and permission context of a signed source, rebuilt from
/// its base cut. The signed lists must lie strictly past that cut.
pub(in crate::core) fn complete(
    tx: &impl TxRead,
    entry: &Segment,
    hash: [u8; 32],
) -> Result<(Vec<SegmentRef>, SegmentAuthority)> {
    let reference = SegmentRef {
        device: entry.device,
        seq: entry.seq,
        hash,
    };
    let cut = base_cut(tx, entry.causality.base, reference)?;
    complete_at(entry, &cut)
}

/// The complete past and permission context of a signed source over a base
/// cut the caller already verified.
pub(in crate::core) fn complete_at(
    entry: &Segment,
    cut: &crate::core::index::BaseCut,
) -> Result<(Vec<SegmentRef>, SegmentAuthority)> {
    let past = causality::segment_past(entry, cut)?;
    let authority = entry
        .causality
        .authority
        .restore(entry.device, &cut.authority_tips)?;
    authority::validate_complete(entry, &authority, &past)?;
    Ok((past, authority))
}

/// Whether a complete cut in author order reaches `position`.
fn inside(cut: &[SegmentRef], position: SegmentRef) -> bool {
    cut.binary_search_by_key(&position.device, |tip| tip.device)
        .is_ok_and(|index| position.seq <= cut[index].seq)
}

/// The complete past a writer knows from `parents` and their clocks.
/// Parents already covered by `base_frontier` need not retain local clocks
/// because `base_frontier` already covers their entire causal past.
fn writer_past(
    tx: &impl TxRead,
    entry: &Segment,
    foreign: &[SegmentRef],
    base_frontier: &[SegmentRef],
) -> Result<(Vec<SegmentRef>, Vec<SegmentRef>)> {
    let parents = causality::parents_of(entry.device, entry.seq, entry.prev, foreign)?;
    let past = causality::complete_past(entry.device, entry.seq, &parents, |parent| {
        match read(tx, parent) {
            // Inside the cut a parent may name another hash, which nobody checks.
            Ok(mut past) => {
                past.retain(|position| !inside(base_frontier, *position));
                Ok(past)
            }
            Err(_) if inside(base_frontier, parent) => Ok(Vec::new()),
            Err(error) => Err(error),
        }
    })?;
    Ok((parents, past))
}

/// Choose the base and author lists of a newly authored segment. The writer
/// takes its latest admitted anchor as the base and lists only what moved past it.
pub(in crate::core) fn prepare(tx: &impl TxRead, entry: &mut Segment) -> Result<()> {
    let foreign = crate::core::index::apply::applied_deps(tx, &entry.device)?;
    prepare_from(tx, entry, &foreign)
}

/// Room a writer keeps in its own author list for the segments it must apply
/// before voting on an open candidate.
pub(in crate::core) const LIST_VOTE_MARGIN: usize = 1_024;

/// Most authors an ordinary foreign segment may bring into this writer's list.
pub(in crate::core) fn list_hold_threshold() -> usize {
    crate::core::index::membership::list_limit().saturating_sub(LIST_VOTE_MARGIN)
}

/// Writer rule, not a reader rule: when this device's next author list is
/// nearly full, a foreign segment whose author the list does not name yet
/// waits for a later anchor. A position inside an open candidate's cut may use
/// the margin, since voting on that candidate needs it applied.
pub(in crate::core) fn holds_for_list(
    tx: &impl TxRead,
    own: DeviceId,
    author: DeviceId,
    seq: u64,
) -> Result<bool> {
    let genesis = tx.identity()?.trust_anchor.genesis_hash;
    let base = super::anchor_archive::head_header(tx)?.map_or(genesis, |head| head.hash);
    let cut = super::anchor_archive::cut_for_anchor(tx, base)?;
    let at_base = |device: DeviceId| {
        cut.frontier
            .binary_search_by_key(&device, |position| position.device)
            .map_or(0, |index| cut.frontier[index].seq)
    };
    let mut listed = 0usize;
    for (device, entry) in tx.all_frontiers()? {
        if device == own || entry.applied_seq <= at_base(device) {
            continue;
        }
        if device == author {
            return Ok(false);
        }
        listed += 1;
    }
    if listed < list_hold_threshold() {
        return Ok(false);
    }
    let needed_for_vote = super::anchor_events::candidates_for_previous(tx, base)?
        .iter()
        .any(|candidate| {
            candidate
                .frontier
                .iter()
                .any(|tip| tip.device == author && tip.seq >= seq)
        });
    Ok(!needed_for_vote || listed >= crate::core::index::membership::list_limit())
}

/// Prepare a segment whose foreign parents the caller has chosen.
pub(in crate::core) fn prepare_from(
    tx: &impl TxRead,
    entry: &mut Segment,
    foreign: &[SegmentRef],
) -> Result<()> {
    entry.causality.base = if matches!(
        entry.records.first(),
        Some(crate::core::index::IndexRecord::Genesis)
    ) {
        crate::core::index::SourceBase::Genesis
    } else {
        let genesis = tx.identity()?.trust_anchor.genesis_hash;
        let base = super::anchor_archive::head_header(tx)?.map_or(genesis, |head| head.hash);
        crate::core::index::SourceBase::Anchor(base)
    };
    let cut = base_cut(
        tx,
        entry.causality.base,
        SegmentRef {
            device: entry.device,
            seq: entry.seq,
            hash: [0; 32],
        },
    )?;
    let (parents, past) = writer_past(tx, entry, foreign, &cut.frontier)?;
    let past = causality::merge_max(&cut.frontier, &past)?;
    entry.causality.listed = causality::list_past(&past, &cut.frontier, Some(entry.device))?;
    let mut tips = cut.authority_tips.clone();
    for parent in &parents {
        match authority_frontier(tx, *parent) {
            Ok(known) => tips.extend(
                known
                    .into_iter()
                    .filter(|tip| !inside(&cut.frontier, tip.segment())),
            ),
            Err(_) if inside(&cut.frontier, *parent) => {}
            Err(error) => return Err(error),
        }
    }
    let complete = authority::from_parent_tips(entry, tips)?;
    entry.causality.authority = complete.listed(entry.device, &cut.authority_tips)?;
    Ok(())
}

/// The complete past must cover the complete past of the author's predecessor
/// and of every listed position, and the permission tips known after each. A
/// parent inside an admitted cut is held only to the hash the cut ends at: a
/// device that starts at a checkpoint may hold nothing else of it (`FORMAT.md §6.1`).
fn require_closed(
    tx: &impl TxRead,
    entry: &Segment,
    past: &[SegmentRef],
    authority: &SegmentAuthority,
) -> Result<()> {
    let (mut open, mut reason) = (Vec::new(), None);
    for parent in causality::direct_parents(entry)? {
        let clock = tx.get_sealed::<Clock>(Table::Settings, &key(parent.device, parent.seq))?;
        if let Err(error) = closes_over(entry, past, authority, parent, clock) {
            open.push(parent);
            reason.get_or_insert(error);
        }
    }
    match reason {
        Some(error) if !super::anchor_archive::covers_anchored_positions(tx, &open)? => Err(error),
        _ => Ok(()),
    }
}

/// Check one parent in full, as far as this device holds its clock.
fn closes_over(
    entry: &Segment,
    past: &[SegmentRef],
    authority: &SegmentAuthority,
    parent: SegmentRef,
    clock: Option<Clock>,
) -> Result<()> {
    let Some(row) = clock else {
        if parent.device == entry.device {
            return Err(invalid("Source predecessor clock is missing"));
        }
        return Ok(());
    };
    if row.hash != parent.hash {
        return Err(invalid(
            "Signed parent differs from its authenticated clock",
        ));
    }
    if !causality::covers_all(past, &row.frontier)? {
        return Err(invalid(
            "Signed author list omits a position its parents already knew",
        ));
    }
    for tip in row.authority.after(parent, row.carries_authority)? {
        let known = if tip.device == entry.device {
            authority.previous
        } else {
            authority
                .dependencies
                .binary_search_by_key(&tip.device, |p| p.device)
                .ok()
                .map(|index| authority.dependencies[index])
        };
        if known.is_none_or(|known| {
            known.authority_seq < tip.authority_seq
                || (known.authority_seq == tip.authority_seq && known != tip)
        }) {
            return Err(invalid(
                "Signed permission list omits a tip its parents already knew",
            ));
        }
    }
    Ok(())
}

/// Check a signed source against its base cut and the clocks of its parents.
pub(in crate::core) fn verify_signed(
    tx: &impl TxRead,
    entry: &Segment,
    hash: [u8; 32],
) -> Result<()> {
    let (past, authority) = complete(tx, entry, hash)?;
    require_closed(tx, entry, &past, &authority)
}

/// Store only after the same transaction checked complete authenticated parents.
pub(in crate::core) fn record(tx: &WriteTx<'_>, entry: &Segment, hash: [u8; 32]) -> Result<()> {
    let identity = tx.identity()?;
    match entry.causality.base {
        crate::core::index::SourceBase::Anchor(base)
            if base != identity.trust_anchor.genesis_hash =>
        {
            entry.causality.base.validate_source(entry)?;
            if entry.vault_id != identity.vault_id {
                return Err(invalid("Source base belongs to another vault"));
            }
        }
        _ => entry
            .causality
            .base
            .verify_bootstrap(entry, hash, &identity.trust_anchor)?,
    }
    let (past, authority) = complete(tx, entry, hash)?;
    require_closed(tx, entry, &past, &authority)?;
    retain(tx, entry, hash, past, authority)
}

/// The complete original proof has already passed independent chain verification;
/// its complete past still comes from its own base cut.
pub(in crate::core) fn record_verified(
    tx: &WriteTx<'_>,
    entry: &Segment,
    hash: [u8; 32],
) -> Result<()> {
    let (past, authority) = complete(tx, entry, hash)?;
    retain(tx, entry, hash, past, authority)
}

fn retain(
    tx: &WriteTx<'_>,
    entry: &Segment,
    hash: [u8; 32],
    past: Vec<SegmentRef>,
    authority: SegmentAuthority,
) -> Result<()> {
    retain_clock(
        tx,
        SegmentRef {
            device: entry.device,
            seq: entry.seq,
            hash,
        },
        Clock {
            base: entry.causality.base,
            authority,
            carries_authority: authority::carries_authority(entry),
            hash,
            frontier: past,
        },
    )
}

/// The checkpoint importer already established complete independent source closure.
/// This stores facts, not a fabricated original signed segment.
pub(in crate::core) fn record_checkpoint_descriptor(
    tx: &WriteTx<'_>,
    source: &crate::core::index::checkpoint_inputs::CheckpointSourceDescriptor,
) -> Result<()> {
    retain_clock(tx, source.reference(), descriptor_clock(source))
}

fn descriptor_clock(
    source: &crate::core::index::checkpoint_inputs::CheckpointSourceDescriptor,
) -> Clock {
    let context = source.causality();
    Clock {
        base: context.base,
        authority: source.complete_authority().clone(),
        carries_authority: context.authority.sequence
            != context.authority.previous.map_or(0, |p| p.authority_seq),
        hash: source.reference().hash,
        frontier: source.complete_past().to_vec(),
    }
}

const RETAINED_EPOCH: &[u8] = b"anchored-source-epoch/v1/";

pub(super) fn anchored_epoch_key(device: DeviceId, seq: u64) -> Vec<u8> {
    [RETAINED_EPOCH, segment_key(&device, seq).as_slice()].concat()
}

/// Install only position, epoch and clock facts from a checked anchored record.
pub(in crate::core) fn record_anchored_original(
    tx: &WriteTx<'_>,
    original: &crate::core::index::checkpoint_inputs::CheckpointOriginalRecord,
    base: [u8; 32],
    anchor: [u8; 32],
) -> Result<()> {
    let source = original.source();
    let context = original.source_causality();
    let prev = original.previous_hash();
    let cut = base_cut(tx, context.base, source)?;
    let past = causality::past(
        source.device,
        source.seq,
        prev,
        &cut.frontier,
        &context.listed,
    )?;
    let complete_authority = context
        .authority
        .restore(source.device, &cut.authority_tips)?;
    let meta = super::metadata_store::SegmentMeta {
        // A sparse format-1 stamp predates the versioned descriptor.
        format: 1,
        epoch: original.key_epoch(),
        prev,
        hash: source.hash,
        len: 0,
        time_ms: original.sealed_epoch_ms(),
        deps: original.dependencies().to_vec(),
        batch: original.batch(),
    };
    let clock = Clock {
        base: context.base,
        authority: complete_authority,
        carries_authority: context.authority.sequence
            != context.authority.previous.map_or(0, |p| p.authority_seq),
        hash: source.hash,
        frontier: past,
    };
    retain_anchored(tx, source, meta, clock, base, anchor)
}

/// Install the same facts from the verified descriptor of a segment that the base
/// cut keeps only for its proof: no record of it will bring them.
pub(in crate::core) fn record_anchored_descriptor(
    tx: &WriteTx<'_>,
    descriptor: &crate::core::index::checkpoint_inputs::CheckpointSourceDescriptor,
    base: [u8; 32],
    anchor: [u8; 32],
) -> Result<()> {
    let source = descriptor.reference();
    let meta = super::metadata_store::SegmentMeta {
        format: descriptor.format(),
        epoch: descriptor.key_epoch(),
        prev: descriptor.previous_hash(),
        hash: source.hash,
        len: 0,
        time_ms: descriptor.sealing_time_epoch_ms(),
        deps: descriptor.dependencies().to_vec(),
        batch: descriptor.batch(),
    };
    retain_anchored(tx, source, meta, descriptor_clock(descriptor), base, anchor)
}

fn retain_anchored(
    tx: &WriteTx<'_>,
    source: SegmentRef,
    meta: super::metadata_store::SegmentMeta,
    clock: Clock,
    base: [u8; 32],
    anchor: [u8; 32],
) -> Result<()> {
    let position = segment_key(&source.device, source.seq);
    let (epoch, batch) = (meta.epoch, meta.batch);
    let fingerprint = anchored_metadata_fingerprint(&meta)?;
    if let Some(existing) = tx.segment_meta(&source.device, source.seq)? {
        if existing
            != (super::metadata_store::SegmentMeta {
                len: existing.len,
                ..meta
            })
        {
            return Err(invalid(
                "Anchored source disagrees with its ordinary metadata",
            ));
        }
    } else {
        tx.put_plain(Table::SegmentMeta, &position, &meta)?;
    }
    retain_clock(tx, source, clock)?;
    let key = anchored_epoch_key(source.device, source.seq);
    let mut value = [base.as_slice(), anchor.as_slice(), &epoch.0].concat();
    if let Some(batch) = batch {
        value.extend_from_slice(&batch.part.to_be_bytes());
        value.extend_from_slice(&batch.of.to_be_bytes());
    }
    if let Some(previous) = tx.get_sealed_bounded::<Vec<u8>>(Table::Settings, &key, 128)? {
        if previous.get(64..) != value.get(64..) {
            return Err(invalid("Anchored source epoch would change"));
        }
    }
    tx.put_sealed(Table::Settings, &key, &value)?;
    tx.put_sealed(
        Table::Settings,
        &anchored_metadata_key(source),
        &fingerprint,
    )
}

/// Record the authenticated ordering metadata of a compacted segment before
/// dropping its local packet bytes from `Table::Segments`.
pub(in crate::core) fn record_compacted_metadata(
    tx: &WriteTx<'_>,
    source: SegmentRef,
    signed: &Segment,
    base: [u8; 32],
    anchor: [u8; 32],
) -> Result<()> {
    let Some(meta) = tx.segment_meta(&source.device, source.seq)? else {
        return Err(invalid("Compacted segment metadata is missing"));
    };
    let fingerprint = anchored_metadata_fingerprint(&meta)?;
    let key = anchored_epoch_key(source.device, source.seq);
    let mut value = [base.as_slice(), anchor.as_slice(), &signed.epoch.0].concat();
    if let Some(batch) = signed.batch {
        value.extend_from_slice(&batch.part.to_be_bytes());
        value.extend_from_slice(&batch.of.to_be_bytes());
    }
    if let Some(previous) = tx.get_sealed_bounded::<Vec<u8>>(Table::Settings, &key, 128)? {
        if previous.get(64..) != value.get(64..) {
            return Err(invalid("Anchored source epoch would change"));
        }
    }
    tx.put_sealed(Table::Settings, &key, &value)?;
    tx.put_sealed(
        Table::Settings,
        &anchored_metadata_key(source),
        &fingerprint,
    )
}

fn anchored_metadata_key(source: SegmentRef) -> Vec<u8> {
    [
        b"anchored-source-metadata/v1/".as_slice(),
        &segment_key(&source.device, source.seq),
    ]
    .concat()
}

fn anchored_metadata_fingerprint(meta: &super::metadata_store::SegmentMeta) -> Result<Vec<u8>> {
    let compacted = super::metadata_store::SegmentMeta {
        len: 0,
        ..meta.clone()
    };
    Ok(blake3::hash(&compacted.encode_wire()?).as_bytes().to_vec())
}

pub(in crate::core) fn check_anchored_metadata(
    tx: &impl TxRead,
    source: SegmentRef,
    meta: &super::metadata_store::SegmentMeta,
) -> Result<bool> {
    let Some(fingerprint) =
        tx.get_sealed_bounded::<Vec<u8>>(Table::Settings, &anchored_metadata_key(source), 64)?
    else {
        return Ok(false);
    };
    if anchored_source(tx, source)?.is_none() || fingerprint != anchored_metadata_fingerprint(meta)?
    {
        return Err(invalid(
            "Anchored source differs from its authenticated ordering metadata",
        ));
    }
    read_clock(tx, source)?;
    Ok(true)
}

pub(in crate::core) struct AnchoredSource {
    pub base: [u8; 32],
    pub anchor: [u8; 32],
    pub epoch: crate::core::index::KeyEpoch,
    pub batch: Option<crate::core::index::BatchPart>,
}

pub(in crate::core) fn anchored_source(
    tx: &impl TxRead,
    source: SegmentRef,
) -> Result<Option<AnchoredSource>> {
    let key = anchored_epoch_key(source.device, source.seq);
    let Some(value) = tx.get_sealed_bounded::<Vec<u8>>(Table::Settings, &key, 128)? else {
        return Ok(None);
    };
    if !matches!(value.len(), 96 | 104) {
        return Err(invalid("Anchored source epoch format differs"));
    }
    let base = crate::core::helpers::try_bytes_into(&value[..32])?;
    let frontier = super::anchor_archive::frontier_for_anchor(tx, base)?;
    if frontier
        .binary_search_by_key(&source.device, |tip| tip.device)
        .ok()
        .is_none_or(|index| source.seq > frontier[index].seq)
    {
        return Err(invalid("Retained source lies outside its verified base"));
    }
    let batch = if value.len() == 104 {
        let part = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&value[96..100])?);
        let of = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&value[100..104])?);
        if part == 0 || part > of || u64::from(part) > source.seq {
            return Err(invalid("Anchored source batch position differs"));
        }
        Some(crate::core::index::BatchPart { part, of })
    } else {
        None
    };
    Ok(Some(AnchoredSource {
        base,
        anchor: crate::core::helpers::try_bytes_into(&value[32..64])?,
        epoch: crate::core::index::KeyEpoch(crate::core::helpers::try_bytes_into(&value[64..96])?),
        batch,
    }))
}

/// Audit the sparse source facts persisted by an anchored materialization.
pub(in crate::core) fn check_anchored_originals(tx: &impl TxRead) -> Result<()> {
    tx.visit_raw(
        Table::Settings,
        RETAINED_EPOCH,
        Some(&crate::core::helpers::prefix_end(RETAINED_EPOCH)),
        |key, _| {
            let (device, seq) =
                super::metadata_store::decode_segment_key(&key[RETAINED_EPOCH.len()..])?;
            let hash = tx
                .segment_hash(&device, seq)?
                .ok_or_else(|| invalid("Anchored source has no permanent position"))?;
            let source = SegmentRef { device, seq, hash };
            let retained = anchored_source(tx, source)?
                .ok_or_else(|| invalid("Anchored source epoch disappeared"))?;
            let anchor = super::anchor_archive::candidate_for_identity(tx, retained.anchor)?;
            if anchor.previous_anchor != retained.base {
                return Err(invalid("Retained source checkpoint differs from its base"));
            }
            if tx
                .segment_meta(&device, seq)?
                .is_some_and(|meta| meta.epoch != retained.epoch || meta.batch != retained.batch)
            {
                return Err(invalid(
                    "Anchored source epoch differs from ordinary metadata",
                ));
            }
            read_clock(tx, source)?;
            Ok(())
        },
    )
}

fn retain_clock(tx: &WriteTx<'_>, source: SegmentRef, row: Clock) -> Result<()> {
    let row_key = key(source.device, source.seq);
    if let Some(old) = tx.get_sealed::<Clock>(Table::Settings, &row_key)? {
        if old != row {
            return Err(invalid(
                "Source clock would replace an immutable signed position",
            ));
        }
        return Ok(());
    }
    tx.put_sealed(Table::Settings, &row_key, &row)
}

pub(in crate::core) fn record_proof(
    tx: &WriteTx<'_>,
    entry: &Segment,
    hash: [u8; 32],
    cut: Option<&crate::core::index::BaseCut>,
) -> Result<()> {
    match cut {
        Some(cut) => {
            let (past, authority) = complete_at(entry, cut)?;
            retain(tx, entry, hash, past, authority)?;
        }
        None => record_verified(tx, entry, hash)?,
    }
    let key = [PROOF_TIP_PREFIX, entry.device.0.as_slice()].concat();
    if let Some(old) = tx.get_sealed::<ProofTip>(Table::Settings, &key)? {
        if old.0.device != entry.device || (old.0.seq == entry.seq && old.0.hash != hash) {
            return Err(invalid(
                "Proof source tip conflicts with its immutable author chain",
            ));
        }
        if old.0.seq >= entry.seq {
            return Ok(());
        }
    }
    tx.put_sealed(
        Table::Settings,
        &key,
        &ProofTip(SegmentRef {
            device: entry.device,
            seq: entry.seq,
            hash,
        }),
    )
}

/// One bounded row per proof author, without scanning every archived proof body.
pub(in crate::core) fn proof_frontiers(tx: &impl TxRead) -> Result<Vec<SegmentRef>> {
    let mut end = PROOF_TIP_PREFIX.to_vec();
    let last = end
        .last_mut()
        .ok_or_else(|| invalid("Missing proof tip prefix"))?;
    *last += 1;
    let mut result = Vec::new();
    for (key, _) in tx.range_raw(Table::Settings, PROOF_TIP_PREFIX, Some(&end), usize::MAX)? {
        let tip = tx
            .get_sealed::<ProofTip>(Table::Settings, &key)?
            .ok_or_else(|| invalid("Proof tip disappeared"))?
            .0;
        if key.len() != PROOF_TIP_PREFIX.len() + 32 || key[PROOF_TIP_PREFIX.len()..] != tip.device.0
        {
            return Err(invalid("Proof tip author key differs"));
        }
        result.push(tip);
    }
    Ok(result)
}

pub(in crate::core) fn at(tx: &impl TxRead, device: DeviceId, seq: u64) -> Result<Vec<SegmentRef>> {
    let hash = tx
        .segment_hash(&device, seq)?
        .ok_or_else(|| invalid("Causal comparison source hash is missing"))?;
    read(tx, SegmentRef { device, seq, hash })
}

#[cfg(test)]
mod format_polish_tests {
    use super::*;

    #[test]
    fn format_polish_local_source_clock_requires_present_authority() {
        let missing_authority = pb::LocalSourceClock {
            source_hash: vec![1; 32],
            base_anchor: None,
            author_list: Vec::new(),
            authority: None,
        };
        assert!(Clock::decode_wire(&missing_authority.encode_to_vec()).is_err());

        let valid = pb::LocalSourceClock {
            source_hash: vec![1; 32],
            base_anchor: None,
            author_list: Vec::new(),
            authority: Some(
                crate::core::index::SegmentAuthority::default()
                    .to_proto()
                    .unwrap(),
            ),
        };
        let decoded = Clock::decode_wire(&valid.encode_to_vec()).unwrap();
        assert!(decoded.frontier.is_empty());
        assert_eq!(decoded.base, crate::core::index::SourceBase::Genesis);
    }
}
