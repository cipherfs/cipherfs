//! Native immutable source cuts and acknowledged, bounded original traversal.

use super::*;
use crate::core::index::{Segment, SegmentRef, VersionId, checkpoint::Contribution, segment};
use crate::core::storage::metadata_store::{FrontierEntry, segment_key};
use crate::core::storage::source_clocks as clocks;
use crate::core::wire::index::{segment_ref_from_proto, segment_ref_to_proto};

mod retained;
pub use retained::CheckpointContributions;
use retained::RetainedSource;

const PREFIX: &[u8] = b"checkpoint-source-scan/v1/";
const SCAN_MAX_BYTES: usize = segment::MAX_SEGMENT_BYTES;

mod pool_check;
pub(super) use pool_check::check_complete_pool;

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}
fn key(publication: CheckpointPublicationReservation) -> Vec<u8> {
    [
        PREFIX,
        publication.publisher.0.as_slice(),
        &publication.sequence.to_be_bytes(),
    ]
    .concat()
}
fn decode_reference(bytes: &[u8]) -> Result<SegmentRef> {
    let value = crate::core::wire::decode_message(bytes)?;
    let reference = segment_ref_from_proto(&value)?;
    if reference.seq == 0 || value.encode_to_vec() != bytes {
        return Err(invalid("Checkpoint source reference is not canonical"));
    }
    Ok(reference)
}

/// Fixed native source extent. This is a build input, not an approved checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointSourceCut {
    /// Exact independently authenticated base; currently only K0 is supported.
    pub base_anchor: [u8; 32],
    /// Exact maximal included source per author, in strict author order.
    pub frontier: Vec<SegmentRef>,
}

/// Base frontier used for pre-base pruning (`FORMAT.md §6.4`): empty when
/// `base_anchor == genesis_hash` (no prior anchor exists), otherwise `base_anchor`'s
/// exact admitted frontier.
pub(super) fn base_pruning_frontier(
    tx: &impl TxRead,
    base_anchor: [u8; 32],
) -> Result<Vec<SegmentRef>> {
    if base_anchor == tx.identity()?.trust_anchor.genesis_hash {
        return Ok(Vec::new());
    }
    crate::core::storage::anchor_archive::frontier_for_anchor(tx, base_anchor)
}

/// Number of source descriptor positions inside this author's base anchor cut (`seq <= base_seq`).
/// `base` MUST be empty when `base_anchor == genesis_hash`.
pub(super) fn compacted_descriptor_count(base: &[SegmentRef], author: DeviceId) -> u64 {
    base.binary_search_by_key(&author, |position| position.device)
        .map_or(0, |index| base[index].seq)
}

/// Whether a source lies inside the cut of this base anchor, where a checkpoint
/// may omit its descriptor (`FORMAT.md §6.4`).
pub(super) fn is_compacted_source(
    tx: &impl TxRead,
    base_anchor: [u8; 32],
    source: SegmentRef,
) -> Result<bool> {
    let base = base_pruning_frontier(tx, base_anchor)?;
    Ok(source.seq <= compacted_descriptor_count(&base, source.device))
}

/// Descriptor coverage inside the base cut (`seq <= base_seq`). A checkpoint carries the
/// descriptor of a pre-base position when at least one retained record contribution
/// references `(author, seq)`, OR when the descriptor is a retained `proof_source`
/// (an uncompleted `ReclamationPlan`/`ReclamationCompleted`, `FORMAT.md §6.4`).
#[derive(Default)]
pub(super) struct HistoricalDescriptors {
    carried: std::collections::BTreeSet<(DeviceId, u64)>,
    carried_proofs: std::collections::BTreeSet<(DeviceId, u64)>,
    referenced: std::collections::BTreeSet<(DeviceId, u64)>,
}
impl HistoricalDescriptors {
    /// Note one carried descriptor; true when it lies inside the base cut (`seq <= base_seq`).
    #[cfg(test)]
    pub(super) fn descriptor(&mut self, base: &[SegmentRef], author: DeviceId, seq: u64) -> bool {
        self.descriptor_with_proof(base, author, seq, false)
    }
    /// Note one carried descriptor, marking whether it carries a `proof_source`.
    pub(super) fn descriptor_with_proof(
        &mut self,
        base: &[SegmentRef],
        author: DeviceId,
        seq: u64,
        is_proof: bool,
    ) -> bool {
        let historical = seq <= compacted_descriptor_count(base, author);
        if historical {
            self.carried.insert((author, seq));
            if is_proof {
                self.carried_proofs.insert((author, seq));
            }
        }
        historical
    }
    /// Note one carried record contribution of this source position.
    pub(super) fn record(&mut self, base: &[SegmentRef], author: DeviceId, seq: u64) {
        if seq <= compacted_descriptor_count(base, author) {
            self.referenced.insert((author, seq));
        }
    }
    /// Number of carried historical descriptors of one author.
    pub(super) fn count(&self, author: DeviceId) -> u64 {
        self.carried.range((author, 0)..=(author, u64::MAX)).count() as u64
    }
    /// Every carried record has its descriptor, and every non-proof historical
    /// descriptor is referenced by at least one carried record.
    pub(super) fn finish(&self) -> Result<()> {
        if !self.referenced.is_subset(&self.carried) {
            return Err(invalid(
                "Checkpoint historical descriptors differ from their records",
            ));
        }
        for pos in &self.carried {
            if !self.referenced.contains(pos) && !self.carried_proofs.contains(pos) {
                return Err(invalid(
                    "Checkpoint historical descriptors differ from their records",
                ));
            }
        }
        Ok(())
    }
}

/// Sequence and ordinal of each author's latest `SyncPosition` inside a cut.
pub(super) type LatestPositions = std::collections::BTreeMap<DeviceId, (u64, u32)>;

fn note_position(latest: &mut LatestPositions, author: DeviceId, position: (u64, u32)) {
    let known = latest.entry(author).or_insert(position);
    *known = position.max(*known);
}

/// Note every position one signed original carries; false when it carries none.
pub(super) fn note_original_positions(latest: &mut LatestPositions, source: &Segment) -> bool {
    let mut found = false;
    for (ordinal, record) in source.records.iter().enumerate() {
        if matches!(record, IndexRecord::SyncPosition(_)) {
            note_position(latest, source.device, (source.seq, ordinal as u32));
            found = true;
        }
    }
    found
}

fn record_ordinal(contribution: &Contribution) -> Result<u32> {
    let ordinal = contribution.key().get(40..44);
    Ok(u32::from_be_bytes(crate::core::helpers::try_bytes_into(
        ordinal.ok_or_else(|| invalid("Checkpoint record key lacks ordinal"))?,
    )?))
}

/// Deterministic `FORMAT.md §6.4` active-record survival filter for contributions
/// inside `base_anchor`'s cut (`seq <= base_seq`). Every contribution strictly past
/// `base_anchor`'s cut is always retained.
pub(super) struct PreBaseFilter {
    base_anchor: [u8; 32],
    base_frontier: Vec<SegmentRef>,
    latest_positions: LatestPositions,
    pending_retirements: std::collections::BTreeSet<(DeviceId, u64, u32)>,
    /// Plans accepted at `height <= base_anchor.height` that still lack a counting
    /// `ReclamationCompleted` inside `base_anchor`'s cut (`FORMAT.md §6.4`).
    accepted_uncompleted_plans_in_base: std::collections::BTreeSet<[u8; 32]>,
    uncompleted_reclamation_sources: std::collections::BTreeSet<(DeviceId, u64)>,
}

impl PreBaseFilter {
    pub(super) fn new(tx: &impl TxRead, cut: &CheckpointSourceCut) -> Result<Self> {
        Self::from_frontier(tx, cut.base_anchor, &cut.frontier)
    }

    pub(super) fn from_frontier(
        tx: &impl TxRead,
        base_anchor: [u8; 32],
        frontier: &[SegmentRef],
    ) -> Result<Self> {
        let mut latest_positions = LatestPositions::new();
        if base_pruning_frontier(tx, base_anchor)?.is_empty() {
            return Self::with_positions(tx, base_anchor, latest_positions);
        }
        let cut_limits: std::collections::BTreeMap<DeviceId, u64> =
            frontier.iter().map(|tip| (tip.device, tip.seq)).collect();
        tx.visit_raw(Table::AuthorIndex, &[], None, |key, _| {
            if key.get(44) != Some(&5) || key.len() < 45 {
                return Ok(());
            }
            let device = DeviceId(crate::core::helpers::try_bytes_into(&key[..32])?);
            let seq = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key[32..40])?);
            let ordinal = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&key[40..44])?);
            if cut_limits.get(&device).is_some_and(|&limit| seq <= limit) {
                note_position(&mut latest_positions, device, (seq, ordinal));
            }
            Ok(())
        })?;
        Self::with_positions(tx, base_anchor, latest_positions)
    }

    /// The filter for a cut whose latest positions the caller has read from the
    /// signed originals themselves, however much of the log this device applied.
    pub(super) fn with_positions(
        tx: &impl TxRead,
        base_anchor: [u8; 32],
        latest_positions: LatestPositions,
    ) -> Result<Self> {
        use std::collections::BTreeSet;
        let base_frontier = base_pruning_frontier(tx, base_anchor)?;
        if base_frontier.is_empty() {
            return Ok(Self {
                base_anchor,
                base_frontier,
                latest_positions,
                pending_retirements: BTreeSet::new(),
                accepted_uncompleted_plans_in_base: BTreeSet::new(),
                uncompleted_reclamation_sources: BTreeSet::new(),
            });
        }
        let pending_retirements =
            crate::core::index::retirement_finalization::pending_retirements_at_anchor(
                tx,
                base_anchor,
            )?;
        let base_cand =
            crate::core::storage::anchor_archive::candidate_for_identity(tx, base_anchor)?;
        let mut accepted_uncompleted_plans_in_base = BTreeSet::new();
        for (anchor_id, row) in crate::core::storage::reclamation_plans::all_anchor_plans(tx)? {
            if !row.accepted {
                continue;
            }
            if crate::core::storage::anchor_archive::candidate_for_identity(tx, anchor_id)?.height
                > base_cand.height
            {
                continue;
            }
            let completions = crate::core::storage::reclamation_plans::completions(tx, &row.plan)?;
            let completed_in_base = completions.iter().any(|event| {
                crate::core::storage::reclamation_plans::counts(&row, &event.completed)
                    && base_frontier
                        .binary_search_by_key(&event.position.author, |tip| tip.device)
                        .ok()
                        .is_some_and(|idx| event.position.seq <= base_frontier[idx].seq)
            });
            if !completed_in_base {
                accepted_uncompleted_plans_in_base.insert(row.plan);
            }
        }
        let mut uncompleted_reclamation_sources = BTreeSet::new();
        for (plan_id, author, seq) in crate::core::storage::reclamation_plans::all_plan_sources(tx)?
        {
            if accepted_uncompleted_plans_in_base.contains(&plan_id)
                && seq <= compacted_descriptor_count(&base_frontier, author)
            {
                uncompleted_reclamation_sources.insert((author, seq));
            }
        }
        for (plan_id, author, seq) in
            crate::core::storage::reclamation_plans::all_completion_sources(tx)?
        {
            if accepted_uncompleted_plans_in_base.contains(&plan_id)
                && seq <= compacted_descriptor_count(&base_frontier, author)
            {
                uncompleted_reclamation_sources.insert((author, seq));
            }
        }
        Ok(Self {
            base_anchor,
            base_frontier,
            latest_positions,
            pending_retirements,
            accepted_uncompleted_plans_in_base,
            uncompleted_reclamation_sources,
        })
    }

    pub(super) fn is_pre_base(&self, author: DeviceId, seq: u64) -> bool {
        seq <= compacted_descriptor_count(&self.base_frontier, author)
    }

    pub(super) fn retain_record(
        &self,
        tx: &impl TxRead,
        author: DeviceId,
        seq: u64,
        kind: crate::core::index::checkpoint::ContributionKind,
        contribution: &Contribution,
    ) -> Result<bool> {
        use crate::core::index::checkpoint::ContributionKind;
        use crate::core::wire::{generated as public, index as values};
        if !self.is_pre_base(author, seq) {
            return Ok(true);
        }
        match kind {
            ContributionKind::Entries => {
                let record = contribution.record_input()?;
                let body: public::IndexRecordBody =
                    crate::core::wire::decode_message(&record.body)?;
                let Some(public::index_record_body::Kind::Version(version_bytes)) = body.kind
                else {
                    return Err(invalid("Checkpoint entry contribution is not a version"));
                };
                let id = VersionId(blake3::derive_key(
                    crate::core::format::labels::VERSION_ID,
                    &version_bytes,
                ));
                Ok(!crate::core::storage::anchor_archive::compacted_version(
                    tx,
                    self.base_anchor,
                    id,
                )?)
            }
            ContributionKind::Locators => {
                let record = contribution.record_input()?;
                let body: public::IndexRecordBody =
                    crate::core::wire::decode_message(&record.body)?;
                let Some(public::index_record_body::Kind::PackLocator(locator)) = body.kind else {
                    return Err(invalid(
                        "Checkpoint locator contribution is not a PackLocator",
                    ));
                };
                let parsed = values::locator_from_proto(&locator, author)?;
                let pack = parsed
                    .pack
                    .pack_id()
                    .ok_or_else(|| invalid("Checkpoint locator has invalid pack identity"))?;
                Ok(!crate::core::storage::anchor_archive::compacted_pack(
                    tx,
                    self.base_anchor,
                    pack,
                )?)
            }
            ContributionKind::Positions => {
                let ordinal = record_ordinal(contribution)?;
                Ok(!self
                    .latest_positions
                    .get(&author)
                    .is_some_and(|&latest| (seq, ordinal) < latest))
            }
            // A cancellation settles nothing once the proposal it follows is no longer
            // pending, and the same holds for a settled proposal submitted once more.
            ContributionKind::Retirements => {
                Ok(self
                    .pending_retirements
                    .contains(&(author, seq, record_ordinal(contribution)?)))
            }
            _ => Ok(true),
        }
    }

    /// Whether a pre-base segment descriptor should be carried (`FORMAT.md §6.4`):
    /// retained iff at least one record contribution in kinds `1, 2, 4, 5` survives,
    /// OR the segment is a `proof_source` carrying an uncompleted `ReclamationPlan`
    /// or `ReclamationCompleted`.
    pub(super) fn retain_descriptor(
        &self,
        tx: &impl TxRead,
        source: &CheckpointSource,
    ) -> Result<bool> {
        use crate::core::index::checkpoint::ContributionKind;
        let reference = source.reference();
        if !self.is_pre_base(reference.device, reference.seq) {
            return Ok(true);
        }
        for item in source.contributions() {
            let item = item?;
            if item.kind != ContributionKind::SegmentDescriptors
                && self.retain_record(
                    tx,
                    reference.device,
                    reference.seq,
                    item.kind,
                    &item.contribution,
                )?
            {
                return Ok(true);
            }
        }
        if let Some(segment) = source.segment() {
            return self.segment_has_uncompleted_reclamation(segment);
        }
        if let Some(item) = source.contributions().next() {
            let item = item?;
            if item.kind == ContributionKind::SegmentDescriptors {
                return self.retain_descriptor_value(tx, item.contribution.value());
            }
        }
        Ok(self
            .uncompleted_reclamation_sources
            .contains(&(reference.device, reference.seq)))
    }

    fn segment_has_uncompleted_reclamation(&self, segment: &Segment) -> Result<bool> {
        for record in &segment.records {
            match record {
                IndexRecord::ReclamationPlan(plan) => {
                    if self
                        .accepted_uncompleted_plans_in_base
                        .contains(&plan.identity()?)
                    {
                        return Ok(true);
                    }
                }
                IndexRecord::ReclamationCompleted(completed) => {
                    if self
                        .accepted_uncompleted_plans_in_base
                        .contains(&completed.plan)
                    {
                        return Ok(true);
                    }
                }
                _ => {}
            }
        }
        Ok(false)
    }

    /// Normalize a retained pre-base `SegmentDescriptors` contribution: if the
    /// segment is retained solely for surviving non-proof records (its reclamation
    /// proofs are rejected, unselected, stale, or completed in `base_anchor`),
    /// strip `proof_source` and degrade to a compact `CheckpointSegmentInput`
    /// (`FORMAT.md §6.4`).
    pub(super) fn project_descriptor(
        &self,
        tx: &impl TxRead,
        author: DeviceId,
        seq: u64,
        contribution: Contribution,
    ) -> Result<Contribution> {
        use crate::core::wire::generated as public;
        use prost::Message;
        if !self.is_pre_base(author, seq) {
            return Ok(contribution);
        }
        let raw: public::CheckpointSegmentInput =
            crate::core::wire::decode_message(contribution.value())?;
        if raw.proof_source.is_empty() || self.retain_descriptor_value(tx, contribution.value())? {
            return Ok(contribution);
        }
        let mut expanded = crate::core::index::checkpoint_inputs::expand_segment_input(
            contribution.key(),
            contribution.value(),
            &|epoch| tx.proof_index_key(epoch),
        )?;
        expanded.proof_source.clear();
        Contribution::new(
            contribution.key().to_vec(),
            expanded.encode_to_vec(),
            contribution.commit_time_ms(),
        )
    }

    /// Whether a pre-base `SegmentDescriptors` contribution carries a `proof_source`
    /// with at least one uncompleted `ReclamationPlan` or `ReclamationCompleted`.
    pub(super) fn retain_descriptor_value(
        &self,
        tx: &impl TxRead,
        descriptor_value: &[u8],
    ) -> Result<bool> {
        use crate::core::wire::generated as public;
        let input: public::CheckpointSegmentInput =
            crate::core::wire::decode_message(descriptor_value)?;
        if input.proof_source.is_empty() {
            return Ok(false);
        }
        let header = segment::verify_signature(&input.proof_source)?;
        let Some(index_key) = tx.proof_index_key(header.epoch) else {
            return Err(Error::not_found("Proof source epoch key is unavailable"));
        };
        let epoch_keys: std::collections::BTreeMap<_, _> = tx.epoch_keys()?.into_iter().collect();
        let genesis_epoch = tx.identity()?.genesis_key_epoch;
        let decoded = segment::decode_from_epoch_keys(
            &input.proof_source,
            &index_key,
            Some(genesis_epoch),
            &epoch_keys,
            &crate::core::index::manifest::UnresolvedPages,
        )?;
        self.segment_has_uncompleted_reclamation(&decoded)
    }
}

/// One exact source within a captured cut, backed by its signed container or
/// complete approved inputs. Selected current file views never supply originals.
pub struct CheckpointSource {
    reference: SegmentRef,
    bytes: Vec<u8>,
    decoded: Option<Segment>,
    retained: Option<RetainedSource>,
}
impl CheckpointSource {
    pub(super) fn from_verified_original(bytes: Vec<u8>, decoded: Segment) -> Self {
        Self {
            reference: SegmentRef {
                device: decoded.device,
                seq: decoded.seq,
                hash: crate::core::index::segment::segment_hash(&bytes),
            },
            bytes,
            decoded: Some(decoded),
            retained: None,
        }
    }
    /// Permanent exact author-chain position.
    pub fn reference(&self) -> SegmentRef {
        self.reference
    }
    /// Complete signed container when present; approved retained inputs have none.
    pub fn original_bytes(&self) -> Option<&[u8]> {
        self.decoded.as_ref().map(|_| self.bytes.as_slice())
    }
    /// Number of aligned original records in the exact source descriptor.
    pub fn record_count(&self) -> u32 {
        self.decoded.as_ref().map_or_else(
            || {
                self.retained
                    .as_ref()
                    .and_then(|v| v.descriptor.as_ref())
                    .map_or(0, |(descriptor, _)| descriptor.record_count())
            },
            |v| v.records.len() as u32,
        )
    }
    /// Exact original IndexRecordBody from the signed packet or approved input.
    pub fn original_record(&self, ordinal: u32) -> Result<Vec<u8>> {
        if let Some(segment) = &self.decoded {
            return Ok(segment.record_body(ordinal as usize)?.body().to_vec());
        }
        Ok(self
            .retained
            .as_ref()
            .ok_or_else(|| invalid("Retained source is missing"))?
            .original(ordinal)?
            .contribution
            .record_input()?
            .body)
    }
    /// Complete original record input, preserving its exact original source stamp.
    pub fn record_input(&self, ordinal: u32) -> Result<Vec<u8>> {
        if let Some(segment) = &self.decoded {
            return Contribution::original_record_input(segment, ordinal);
        }
        Ok(self
            .retained
            .as_ref()
            .ok_or_else(|| invalid("Retained source is missing"))?
            .original(ordinal)?
            .contribution
            .value()
            .to_vec())
    }
    /// Original signed source when locally present; retained facts never make a packet.
    pub fn segment(&self) -> Option<&Segment> {
        self.decoded.as_ref()
    }
    /// Whether any record of this source projects a checkpoint contribution,
    /// which is what keeps its descriptor in a checkpoint below the base.
    pub fn has_record_contributions(&self) -> Result<bool> {
        for item in self.contributions() {
            if item?.kind != crate::core::index::checkpoint::ContributionKind::SegmentDescriptors {
                return Ok(true);
            }
        }
        Ok(false)
    }
    /// Whether this source can supply its descriptor for records to join.
    pub fn has_descriptor(&self) -> bool {
        self.retained
            .as_ref()
            .is_none_or(|retained| retained.descriptor.is_some())
    }
    /// Stream exact immutable inputs in original ordinal/subprojection order.
    pub fn contributions(&self) -> CheckpointContributions<'_> {
        CheckpointContributions::new(self)
    }
    /// Restore the same bookmark through either authenticated source carrier.
    pub fn resume_contributions(&self, cursor: &[u8]) -> Result<CheckpointContributions<'_>> {
        CheckpointContributions::resume(self, cursor)
    }
    /// Resolve one exact original projection without walking earlier locator ranges.
    pub fn contribution_at(
        &self,
        kind: crate::core::index::checkpoint::ContributionKind,
        key: &[u8],
    ) -> Result<crate::core::index::checkpoint_inputs::ClassifiedContribution> {
        use crate::core::index::checkpoint::ContributionKind;
        if key.len() < 40
            || key[..32] != self.reference.device.0
            || key[32..40] != self.reference.seq.to_be_bytes()
        {
            return Err(invalid("Checkpoint projection names a different original"));
        }
        if let Some(retained) = &self.retained {
            return retained.point(kind, key);
        }
        let ordinal = if kind == ContributionKind::SegmentDescriptors {
            0
        } else {
            u32::from_be_bytes(crate::core::helpers::try_bytes_into(
                key.get(40..44)
                    .ok_or_else(|| invalid("Missing projection ordinal"))?,
            )?)
        };
        let cursor = pb::LocalCheckpointProjectionCursor {
            source: segment_ref_to_proto(&self.reference).encode_to_vec(),
            emitted_source: kind != ContributionKind::SegmentDescriptors,
            ordinal,
            sub_index: 0,
        }
        .encode_to_vec();
        let projected = self
            .resume_contributions(&cursor)?
            .next()
            .ok_or_else(|| invalid("Checkpoint projection is absent from original"))??;
        if projected.kind != kind || projected.contribution.key() != key {
            return Err(invalid(
                "Checkpoint projection differs from original position",
            ));
        }
        Ok(projected)
    }
}

struct Scan(pb::LocalCheckpointSourceScan);
impl Scan {
    fn cut(&self) -> Result<CheckpointSourceCut> {
        let result = CheckpointSourceCut {
            base_anchor: crate::core::helpers::try_bytes_into(&self.0.base_anchor)?,
            frontier: self
                .0
                .frontier
                .iter()
                .map(|body| decode_reference(body))
                .collect::<Result<_>>()?,
        };
        if result.base_anchor == [0; 32]
            || result.frontier.is_empty()
            || result
                .frontier
                .windows(2)
                .any(|pair| pair[0].device >= pair[1].device)
        {
            return Err(invalid("Invalid checkpoint source cut"));
        }
        Ok(result)
    }
    fn validate(&self) -> Result<()> {
        if self
            .0
            .consumer
            .as_ref()
            .is_some_and(|v| v.is_empty() || v.len() > 128)
        {
            return Err(invalid("Invalid checkpoint source consumer identity"));
        }
        let cut = self.cut()?;
        let index = self.0.author_index as usize;
        if index > cut.frontier.len() || self.0.next_sequence == 0 {
            return Err(invalid("Invalid checkpoint source scan position"));
        }
        let previous = self
            .0
            .previous_hash
            .as_deref()
            .map(crate::core::helpers::try_bytes_into::<32>)
            .transpose()?;
        let last = self
            .0
            .last_acknowledged
            .as_deref()
            .map(decode_reference)
            .transpose()?;
        let expected_last = if self.0.next_sequence == 1 {
            if previous.is_some() {
                return Err(invalid("Unexpected source predecessor at author start"));
            }
            index.checked_sub(1).map(|i| cut.frontier[i])
        } else {
            let tip = cut
                .frontier
                .get(index)
                .ok_or_else(|| invalid("Completed source scan has a noninitial sequence"))?;
            if self.0.next_sequence > tip.seq {
                return Err(invalid("Checkpoint source position exceeds the cut"));
            }
            Some(SegmentRef {
                device: tip.device,
                seq: self.0.next_sequence - 1,
                hash: previous.ok_or_else(|| invalid("Checkpoint source predecessor is absent"))?,
            })
        };
        if last != expected_last {
            return Err(invalid(
                "Checkpoint source acknowledgement differs from progress",
            ));
        }
        Ok(())
    }
}
impl WireValue for Scan {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let bytes = self.0.encode_to_vec();
        if bytes.len() > SCAN_MAX_BYTES {
            return Err(invalid("Checkpoint source scan exceeds its byte bound"));
        }
        Ok(bytes)
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > SCAN_MAX_BYTES {
            return Err(invalid("Checkpoint source scan exceeds its byte bound"));
        }
        let result = Self(crate::core::wire::decode_message(bytes)?);
        if result.encode_wire()? != bytes {
            return Err(invalid("Noncanonical checkpoint source scan"));
        }
        Ok(result)
    }
}

fn load(tx: &impl TxRead, publication: CheckpointPublicationReservation) -> Result<Scan> {
    tx.get_sealed(Table::Settings, &key(publication))?
        .ok_or_else(|| Error::not_found("Checkpoint source scan is unavailable"))
}
fn check_cut(tx: &impl TxRead, scan: &Scan) -> Result<CheckpointSourceCut> {
    scan.validate()?;
    let cut = scan.cut()?;
    crate::core::storage::anchor_archive::require_cut_extends_base(
        tx,
        cut.base_anchor,
        &cut.frontier,
    )?;
    for tip in &cut.frontier {
        if tx.segment_hash(&tip.device, tip.seq)? != Some(tip.hash)
            && !is_omitted_base_tip(tx, cut.base_anchor, *tip)?
        {
            return Err(invalid(
                "Checkpoint cut differs from the permanent author chain",
            ));
        }
    }
    if let Some(last) = scan
        .0
        .last_acknowledged
        .as_deref()
        .map(decode_reference)
        .transpose()?
    {
        if tx.segment_hash(&last.device, last.seq)? != Some(last.hash)
            && !is_omitted_base_tip(tx, cut.base_anchor, last)?
        {
            return Err(invalid(
                "Checkpoint source progress differs from the permanent author chain",
            ));
        }
    }
    Ok(cut)
}
/// A base tip of which nothing survived has no position row on a device that
/// joined from a checkpoint (`FORMAT.md §6.4`); the base anchor names its hash.
pub(super) fn is_omitted_base_tip(
    tx: &impl TxRead,
    base_anchor: [u8; 32],
    tip: SegmentRef,
) -> Result<bool> {
    Ok(tx.segment_hash(&tip.device, tip.seq)?.is_none()
        && base_pruning_frontier(tx, base_anchor)?.contains(&tip))
}
pub(super) fn source_prefix(
    cut: &CheckpointSourceCut,
    at: SegmentRef,
    include: bool,
) -> Result<u64> {
    let mut total = 0u64;
    for tip in &cut.frontier {
        if tip.device == at.device {
            if at.seq == 0 || at.seq > tip.seq {
                return Err(invalid("Checkpoint input cursor is outside its cut"));
            }
            return total
                .checked_add(at.seq - u64::from(!include))
                .ok_or_else(|| invalid("Checkpoint input cursor count overflow"));
        }
        total = total
            .checked_add(tip.seq)
            .ok_or_else(|| invalid("Checkpoint input cut count overflow"))?;
    }
    Err(invalid("Checkpoint input cursor author is outside its cut"))
}

fn next_reference(
    tx: &impl TxRead,
    scan: &Scan,
    cut: &CheckpointSourceCut,
) -> Result<Option<SegmentRef>> {
    let Some(tip) = cut.frontier.get(scan.0.author_index as usize) else {
        return Ok(None);
    };
    reference_at_or_after(tx, cut, *tip, scan.0.next_sequence).map(Some)
}

pub(super) fn reference_at_or_after(
    tx: &impl TxRead,
    cut: &CheckpointSourceCut,
    tip: SegmentRef,
    seq: u64,
) -> Result<SegmentRef> {
    if seq == 0 || seq > tip.seq {
        return Err(invalid("Checkpoint source sequence exceeds its cut"));
    }
    if let Some(hash) = tx.segment_hash(&tip.device, seq)? {
        return Ok(SegmentRef {
            device: tip.device,
            seq,
            hash,
        });
    }
    let base = base_pruning_frontier(tx, cut.base_anchor)?;
    let compacted = compacted_descriptor_count(&base, tip.device);
    if seq > compacted {
        return Err(invalid(
            "Checkpoint source has a permanent author-chain hole",
        ));
    }
    let bound = tip.seq.min(compacted.saturating_add(1));
    let lower = segment_key(&tip.device, seq);
    let upper = crate::core::helpers::prefix_end(&segment_key(&tip.device, bound));
    let end = (!upper.is_empty()).then_some(upper.as_slice());
    let Some((key, bytes)) = tx.first_raw_bounded(Table::SegmentHashes, &lower, end, 40, 32)?
    else {
        // Nothing is left up to an omitted tip, which then ends its author's scan.
        return base
            .contains(&tip)
            .then_some(tip)
            .ok_or_else(|| invalid("Checkpoint source has no exact base position"));
    };
    let (device, seq) = crate::core::storage::metadata_store::decode_segment_key(&key)?;
    if device != tip.device || seq > tip.seq || seq > bound {
        return Err(invalid("Checkpoint source position exceeds its cut"));
    }
    Ok(SegmentRef {
        device,
        seq,
        hash: crate::core::helpers::try_bytes_into(&bytes)?,
    })
}

fn current(inner: &VaultInner, tx: &impl TxRead, scan: &Scan) -> Result<Option<CheckpointSource>> {
    let cut = check_cut(tx, scan)?;
    let Some(reference) = next_reference(tx, scan, &cut)? else {
        return Ok(None);
    };
    let previous = if reference.seq == scan.0.next_sequence {
        scan.0
            .previous_hash
            .as_deref()
            .map(crate::core::helpers::try_bytes_into::<32>)
            .transpose()?
    } else {
        tx.segment_meta(&reference.device, reference.seq)?
            .and_then(|meta| meta.prev)
    };
    original_at(inner, tx, &cut, reference, previous).map(Some)
}

pub(super) fn original_at(
    inner: &VaultInner,
    tx: &impl TxRead,
    cut: &CheckpointSourceCut,
    reference: SegmentRef,
    previous: Option<[u8; 32]>,
) -> Result<CheckpointSource> {
    let tip = cut
        .frontier
        .binary_search_by_key(&reference.device, |p| p.device)
        .ok()
        .map(|i| cut.frontier[i])
        .ok_or_else(|| invalid("Checkpoint original author is outside cut"))?;
    let seq = reference.seq;
    let hash = reference.hash;
    if reference == tip && is_omitted_base_tip(tx, cut.base_anchor, tip)? {
        return Ok(CheckpointSource {
            reference,
            bytes: Vec::new(),
            decoded: None,
            retained: Some(RetainedSource {
                reference,
                descriptor: None,
                reader: inner.db.weak_reader()?,
            }),
        });
    }
    if seq == 0 || seq > tip.seq || tx.segment_hash(&reference.device, seq)? != Some(hash) {
        return Err(invalid(
            "Checkpoint original is outside authenticated source cut",
        ));
    }
    let row_key = segment_key(&reference.device, seq);
    let mut bytes = None;
    for table in [
        Table::Segments,
        Table::AuthoritySegments,
        Table::BootstrapSources,
    ] {
        if let Some(raw) = tx.get_raw_bounded(table, &row_key, segment::MAX_SEGMENT_BYTES + 32)? {
            bytes = Some(raw);
            break;
        }
    }
    if bytes.is_none() {
        bytes = inner.archived_original_at(tx, reference.device, seq)?;
    }
    let Some(bytes) = bytes else {
        let native = inner.db.read()?;
        if crate::core::storage::checkpoint_sources::provenance(&native, reference)?.is_none() {
            let base = base_pruning_frontier(tx, cut.base_anchor)?;
            if seq > compacted_descriptor_count(&base, reference.device)
                || clocks::anchored_source(&native, reference)?.is_none()
            {
                return Err(Error::not_found(
                    "Original checkpoint source is unavailable",
                ));
            }
            // An imported checkpoint carries the descriptor of every historical
            // source with a record contribution; the next one carries it again.
            let descriptor = match crate::core::storage::checkpoint_contributions::get(
                &native,
                crate::core::index::checkpoint::ContributionKind::SegmentDescriptors,
                &row_key,
            ) {
                Err(Error::NotFound(_)) => None,
                Err(error) => return Err(error),
                Ok(item) => Some((
                    crate::core::index::checkpoint_inputs::CheckpointSourceDescriptor::decode(
                        &item.contribution,
                        &inner.trust_anchor,
                        &|epoch| {
                            inner
                                .index_keys
                                .get(&epoch)
                                .map(|key| zeroize::Zeroizing::new(**key))
                        },
                        |hash| crate::core::storage::anchor_archive::cut_for_anchor(tx, hash),
                    )?,
                    item.contribution,
                )),
            };
            return Ok(CheckpointSource {
                reference,
                bytes: Vec::new(),
                decoded: None,
                retained: Some(RetainedSource {
                    reference,
                    descriptor,
                    reader: inner.db.weak_reader()?,
                }),
            });
        }
        let descriptor = super::importer::active_source(inner, &native, reference)?;
        if descriptor.previous_hash() != previous {
            return Err(invalid("Retained author predecessor differs"));
        }
        check_past(tx, cut, descriptor.complete_past())?;
        if let Some(batch) = descriptor.batch() {
            if seq
                .checked_add(u64::from(batch.of - batch.part))
                .is_none_or(|last| last > tip.seq)
            {
                return Err(invalid(
                    "Checkpoint cut splits a retained atomic source batch",
                ));
            }
        }
        let descriptor = match crate::core::storage::checkpoint_contributions::get(
            &native,
            crate::core::index::checkpoint::ContributionKind::SegmentDescriptors,
            &row_key,
        ) {
            Ok(item) => Some((descriptor, item.contribution)),
            // The checkpoint omitted it, so the next one has nothing to carry.
            Err(Error::NotFound(_)) if is_compacted_source(tx, cut.base_anchor, reference)? => None,
            Err(error) => return Err(error),
        };
        return Ok(CheckpointSource {
            reference,
            bytes: Vec::new(),
            decoded: None,
            retained: Some(RetainedSource {
                reference,
                descriptor,
                reader: inner.db.weak_reader()?,
            }),
        });
    };
    if segment::segment_hash(&bytes) != hash {
        return Err(invalid("Checkpoint original source hash differs"));
    }
    let header = segment::verify_signature(&bytes)?;
    if header.device != reference.device || header.seq != reference.seq {
        return Err(invalid("Checkpoint original source position differs"));
    }
    let index_key = inner
        .index_keys
        .get(&header.epoch)
        .ok_or_else(|| Error::not_found("Checkpoint original source epoch is unavailable"))?;
    let decoded = inner.decode_index_segment(&bytes, index_key)?;
    inner.validate_version_identities(&decoded.records)?;
    if matches!(decoded.causality.base, crate::core::index::SourceBase::Anchor(base) if base != inner.trust_anchor.genesis_hash)
    {
        crate::core::storage::finality::validate_active_records(tx, &decoded)?;
    } else {
        decoded
            .causality
            .base
            .verify_bootstrap(&decoded, hash, &inner.trust_anchor)?;
    }
    if decoded.vault_id != inner.vault_id || decoded.prev != previous {
        return Err(invalid(
            "Checkpoint original vault or author predecessor differs",
        ));
    }
    let (past, authority) = clocks::complete(tx, &decoded, hash)?;
    if past != clocks::read(tx, reference)?
        || authority != clocks::authority_context(tx, reference)?
        || decoded.causality.base != clocks::base_context(tx, reference)?
    {
        return Err(invalid(
            "Checkpoint original differs from its immutable source clock",
        ));
    }
    check_past(tx, cut, &past)?;
    if let Some(batch) = decoded.batch {
        let remaining = u64::from(batch.of - batch.part);
        if seq.checked_add(remaining).is_none_or(|last| last > tip.seq) {
            return Err(invalid("Checkpoint cut splits an atomic source batch"));
        }
    }
    Ok(CheckpointSource {
        reference,
        bytes,
        decoded: Some(decoded),
        retained: None,
    })
}

fn check_tip_past(tx: &impl TxRead, cut: &CheckpointSourceCut, tip: SegmentRef) -> Result<()> {
    if is_omitted_base_tip(tx, cut.base_anchor, tip)? {
        return Ok(());
    }
    check_past(tx, cut, &clocks::read(tx, tip)?)
}

fn check_past(tx: &impl TxRead, cut: &CheckpointSourceCut, past: &[SegmentRef]) -> Result<()> {
    let mut base = None;
    for parent in past {
        let position = cut
            .frontier
            .binary_search_by_key(&parent.device, |p| p.device)
            .ok()
            .map(|i| cut.frontier[i]);
        let within_cut = parent.seq != 0
            && position.is_some_and(|p| {
                parent.seq < p.seq || (parent.seq == p.seq && parent.hash == p.hash)
            });
        let mut authenticated = tx.segment_hash(&parent.device, parent.seq)? == Some(parent.hash);
        if within_cut && !authenticated {
            if base.is_none() {
                base = Some(base_pruning_frontier(tx, cut.base_anchor)?);
            }
            let frontier = base.as_deref().unwrap_or_default();
            authenticated = parent.seq <= compacted_descriptor_count(frontier, parent.device);
        }
        if !within_cut || !authenticated {
            return Err(invalid(
                "Checkpoint source cut is not exactly causally closed",
            ));
        }
    }
    Ok(())
}

impl Vault {
    /// A matching frontier alone cannot carry a new retirement decision.
    /// Its checkpoint must also bind the anchor that first confirmed the proposal.
    #[cfg(feature = "sync")]
    pub(crate) fn checkpoint_publication_needs_rebase(
        &self,
        publication: CheckpointPublicationReservation,
    ) -> Result<bool> {
        let inner = self.lock_inner()?;
        check_reservation(&inner, publication)?;
        let tx = inner.db.read()?;
        let Some(scan) = tx.get_sealed::<Scan>(Table::Settings, &key(publication))? else {
            return Ok(false);
        };
        let current = crate::core::storage::anchor_archive::head_header(&tx)?
            .map_or(inner.trust_anchor.genesis_hash, |head| head.hash);
        Ok(scan.cut()?.base_anchor != current)
    }

    /// The prior publication tips still present on the local author chains.
    /// Used for scheduling only. Resuming a scan still requires its full cut.
    #[cfg(feature = "sync")]
    pub(crate) fn checkpoint_publication_covered_frontier(
        &self,
        publication: CheckpointPublicationReservation,
    ) -> Result<Vec<SegmentRef>> {
        let inner = self.lock_inner()?;
        check_reservation(&inner, publication)?;
        let tx = inner.db.read()?;
        let Some(scan) = tx.get_sealed::<Scan>(Table::Settings, &key(publication))? else {
            return Ok(Vec::new());
        };
        let mut covered = Vec::new();
        let cut = scan.cut()?;
        for tip in cut.frontier {
            if tx.segment_hash(&tip.device, tip.seq)? == Some(tip.hash)
                || is_omitted_base_tip(&tx, cut.base_anchor, tip)?
            {
                covered.push(tip);
            }
        }
        Ok(covered)
    }

    /// Flush pending receipts and durably capture this publication's immutable
    /// source extent. Repeating start returns the original cut without flushing.
    pub fn start_checkpoint_source_scan(
        &self,
        publication: CheckpointPublicationReservation,
    ) -> Result<CheckpointSourceCut> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let mut inner = self.lock_inner()?;
            check_reservation(&inner, publication)?;
            if let Some(scan) = inner
                .db
                .read()?
                .get_sealed::<Scan>(Table::Settings, &key(publication))?
            {
                return check_cut(&inner.db.read()?, &scan);
            }
            require_publisher(&inner)?;
            // An approved upgrade closes Format 1 at the anchor's cut. The one
            // checkpoint left to publish is the sealing manifest `M_seal`, whose
            // cut is exactly that cut (`FORMAT.md §6.5`), so every Full member
            // seals the same pages. Format-1 segments past the cut, such as the
            // votes that certified the anchor, stay outside it, and a pending
            // tail is not flushed into a log that no longer accepts it.
            let sealing =
                crate::core::storage::anchor_archive::approved_upgrade(&inner.db.read()?)?;
            if sealing.is_none() {
                inner.flush_pending_records()?;
            }
            let tx = inner.db.write()?;
            let base = crate::core::storage::anchor_archive::head_header(&tx)?
                .map_or(inner.trust_anchor.genesis_hash, |head| head.hash);
            let mut tips = Vec::new();
            if let Some((_, anchor)) = sealing {
                tips = crate::core::storage::anchor_archive::frontier_for_anchor(&tx, anchor)?;
            } else {
                // A base tip may have no position row where a checkpoint was joined.
                let omitted = base_pruning_frontier(&tx, base)?;
                tx.visit_raw(Table::SeenFrontier, &[], None, |device_bytes, encoded| {
                    let device = DeviceId(crate::core::helpers::try_bytes_into(device_bytes)?);
                    let entry = FrontierEntry::decode_wire(encoded)?;
                    if entry.applied_seq > entry.seq {
                        return Err(invalid("Applied source frontier exceeds accepted position"));
                    }
                    // Received parts of an incomplete atomic group cannot enter a cut.
                    if entry.applied_seq == 0 {
                        return Ok(());
                    }
                    let hash = match tx.segment_hash(&device, entry.applied_seq)? {
                        Some(hash) => Some(hash),
                        None if entry.seq == entry.applied_seq => Some(entry.hash),
                        None => omitted.iter().find_map(|tip| {
                            (tip.device == device && tip.seq == entry.applied_seq)
                                .then_some(tip.hash)
                        }),
                    }
                    .ok_or_else(|| invalid("Applied source frontier has no permanent hash"))?;
                    tips.push(SegmentRef {
                        device,
                        seq: entry.applied_seq,
                        hash,
                    });
                    Ok(())
                })?;
            }
            let mut frontier = Vec::new();
            let mut frontier_bytes = 0usize;
            for tip in &tips {
                let body = segment_ref_to_proto(tip).encode_to_vec();
                frontier_bytes = frontier_bytes
                    .checked_add(body.len() + 8)
                    .ok_or_else(|| invalid("Checkpoint source cut size overflow"))?;
                if frontier_bytes > SCAN_MAX_BYTES - 1024 {
                    return Err(invalid("Checkpoint source cut exceeds its byte bound"));
                }
                frontier.push(body);
            }
            let scan = Scan(pb::LocalCheckpointSourceScan {
                base_anchor: base.to_vec(),
                frontier,
                author_index: 0,
                next_sequence: 1,
                previous_hash: None,
                last_acknowledged: None,
                consumer: None,
            });
            let cut = check_cut(&tx, &scan)?;
            for tip in &cut.frontier {
                check_tip_past(&tx, &cut, *tip)?;
            }
            tx.put_sealed(Table::Settings, &key(publication), &scan)?;
            tx.commit()?;
            Ok(cut)
        })
    }
    /// Read at most one format-bounded original. It remains the next delivery
    /// across reopen until the exact position is acknowledged after consumption.
    pub fn next_checkpoint_source(
        &self,
        publication: CheckpointPublicationReservation,
    ) -> Result<Option<CheckpointSource>> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            check_reservation(&inner, publication)?;
            let tx = inner.db.read()?;
            current(&inner, &tx, &load(&tx, publication)?)
        })
    }
    /// Persist one consumed exact original. Consumers must commit their effects
    /// idempotently before acknowledging; the last lost response can be retried.
    pub fn acknowledge_checkpoint_source(
        &self,
        publication: CheckpointPublicationReservation,
        reference: SegmentRef,
    ) -> Result<bool> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            check_reservation(&inner, publication)?;
            let tx = inner.db.write()?;
            let changed = acknowledge_in(&inner, &tx, publication, reference, None)?;
            if changed {
                tx.commit()?;
            }
            Ok(changed)
        })
    }
}

#[cfg(all(test, feature = "sync"))]
impl Vault {
    /// Sources of which this device keeps neither the packet nor a pool
    /// row in its index, but only the fact a checkpoint without their
    /// descriptor left.
    pub(crate) fn compacted_source_facts_for_test(&self) -> Result<Vec<SegmentRef>> {
        use crate::core::storage::checkpoint_sources::PREFIX as FACTS;
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let mut found = Vec::new();
        tx.visit_raw(
            Table::Settings,
            FACTS,
            Some(&crate::core::helpers::prefix_end(FACTS)),
            |key, _| {
                let position = &key[FACTS.len()..];
                let mut held = false;
                for table in [
                    Table::Segments,
                    Table::AuthoritySegments,
                    Table::BootstrapSources,
                ] {
                    held |= tx.get_raw(table, position)?.is_some();
                }
                if !held {
                    let (device, seq) =
                        crate::core::storage::metadata_store::decode_segment_key(position)?;
                    let hash = tx
                        .segment_hash(&device, seq)?
                        .ok_or_else(|| invalid("Source fact has no permanent hash"))?;
                    found.push(SegmentRef { device, seq, hash });
                }
                Ok(())
            },
        )?;
        Ok(found)
    }
}

pub(super) fn acknowledge_in(
    inner: &VaultInner,
    tx: &crate::core::storage::metadata_store::WriteTx<'_>,
    publication: CheckpointPublicationReservation,
    reference: SegmentRef,
    consumer: Option<&[u8]>,
) -> Result<bool> {
    let mut scan = load(tx, publication)?;
    check_cut(tx, &scan)?;
    if scan.0.consumer.as_deref() != consumer {
        return Err(Error::PermissionDenied(
            "Checkpoint source is owned by a durable consumer".into(),
        ));
    }
    if scan
        .0
        .last_acknowledged
        .as_deref()
        .map(decode_reference)
        .transpose()?
        == Some(reference)
    {
        return Ok(false);
    }
    let source = current(inner, tx, &scan)?
        .ok_or_else(|| invalid("Checkpoint source scan is already complete"))?;
    if source.reference != reference {
        return Err(invalid("Checkpoint source acknowledgement is out of order"));
    }
    let cut = scan.cut()?;
    if reference.seq == cut.frontier[scan.0.author_index as usize].seq {
        scan.0.author_index += 1;
        scan.0.next_sequence = 1;
        scan.0.previous_hash = None;
    } else {
        scan.0.next_sequence = reference
            .seq
            .checked_add(1)
            .ok_or_else(|| invalid("Checkpoint source sequence overflow"))?;
        scan.0.previous_hash = Some(reference.hash.to_vec());
    }
    scan.0.last_acknowledged = Some(segment_ref_to_proto(&reference).encode_to_vec());
    tx.put_sealed(Table::Settings, &key(publication), &scan)?;

    Ok(true)
}
pub(super) fn claim(
    tx: &crate::core::storage::metadata_store::WriteTx<'_>,
    publication: CheckpointPublicationReservation,
    consumer: &[u8],
) -> Result<CheckpointSourceCut> {
    let mut scan = load(tx, publication)?;
    let cut = check_cut(tx, &scan)?;
    if let Some(existing) = scan.0.consumer.as_deref() {
        if existing != consumer {
            return Err(invalid(
                "Checkpoint source already belongs to another consumer",
            ));
        }
    } else {
        if scan.0.last_acknowledged.is_some() {
            return Err(invalid(
                "Checkpoint input build requires an unconsumed source cut",
            ));
        }
        scan.0.consumer = Some(consumer.to_vec());
        tx.put_sealed(Table::Settings, &key(publication), &scan)?;
    }
    Ok(cut)
}
pub(super) fn cut_for(
    tx: &impl TxRead,
    publication: CheckpointPublicationReservation,
) -> Result<CheckpointSourceCut> {
    check_cut(tx, &load(tx, publication)?)
}
pub(super) fn require_consumer(
    tx: &impl TxRead,
    publication: CheckpointPublicationReservation,
    consumer: &[u8],
) -> Result<()> {
    if load(tx, publication)?.0.consumer.as_deref() != Some(consumer) {
        return Err(invalid(
            "Checkpoint source consumer differs from its registered build",
        ));
    }
    Ok(())
}
pub(super) fn last_acknowledged(
    tx: &impl TxRead,
    publication: CheckpointPublicationReservation,
) -> Result<Option<SegmentRef>> {
    load(tx, publication)?
        .0
        .last_acknowledged
        .as_deref()
        .map(decode_reference)
        .transpose()
}
pub(super) fn reference_for(
    tx: &impl TxRead,
    publication: CheckpointPublicationReservation,
) -> Result<Option<SegmentRef>> {
    let scan = load(tx, publication)?;
    let cut = check_cut(tx, &scan)?;
    next_reference(tx, &scan, &cut)
}
pub(super) fn next_for(
    inner: &VaultInner,
    tx: &impl TxRead,
    publication: CheckpointPublicationReservation,
) -> Result<Option<CheckpointSource>> {
    current(inner, tx, &load(tx, publication)?)
}

pub(super) fn check(inner: &VaultInner, tx: &impl TxRead) -> Result<()> {
    tx.visit_raw(
        Table::Settings,
        PREFIX,
        Some(&crate::core::helpers::prefix_end(PREFIX)),
        |row_key, sealed| {
            let publication = publication_for_row(inner, tx, row_key, PREFIX, 0)?;
            let scan: Scan = tx.open_sealed(Table::Settings, row_key, sealed)?;
            if key(publication) != row_key {
                return Err(invalid("Checkpoint source scan key differs"));
            }
            let cut = check_cut(tx, &scan)?;
            if let Some(consumer) = scan.0.consumer.as_deref() {
                super::inputs::check_owner(tx, publication, consumer)?;
            }
            for tip in &cut.frontier {
                check_tip_past(tx, &cut, *tip)?;
            }
            Ok(())
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A shard sealed for one base may be named again by a manifest with a
    /// later base exactly when its descriptors that fall below the new base
    /// still join a carried record contribution.
    #[test]
    fn reused_descriptors_below_an_advanced_base_must_join_a_record() -> Result<()> {
        let author = DeviceId([5; 32]);
        let at = |seq| SegmentRef {
            device: author,
            seq,
            hash: [seq as u8; 32],
        };
        let check = |base: &[SegmentRef], records: &[u64]| -> Result<u64> {
            let mut historical = HistoricalDescriptors::default();
            for seq in 3..=5 {
                historical.descriptor(base, author, seq);
            }
            for &seq in records {
                historical.record(base, author, seq);
            }
            historical.finish()?;
            Ok(historical.count(author))
        };
        // Sealed under base 2: 3..=5 are all past base.
        assert_eq!(check(&[at(2)], &[4])?, 0);
        // Sealed under base 3: position 3 is inside base and needs a record.
        assert_eq!(check(&[at(3)], &[3, 4])?, 1);
        assert!(check(&[at(3)], &[4]).is_err());
        // Reused under base 5: positions 3, 4, 5 are inside base and all need records.
        assert_eq!(check(&[at(5)], &[3, 4, 5])?, 3);
        // Position 3 without a record: rejected.
        assert!(check(&[at(5)], &[4, 5]).is_err());
        // A record inside base without its descriptor: rejected.
        assert!(check(&[at(5)], &[2, 3, 4, 5]).is_err());
        Ok(())
    }

    fn projection_fixture() -> Result<Segment> {
        use crate::core::index::{
            ContentScheme, FileId, PackLocator, RetireReason, RetirementId, SegmentAuthority,
            SegmentCausality, SourceBase, SubtreeId, SyncPosition, UnitEncryption, VersionBody,
            VersionRecord, encode_record_bodies, segment::RecordCommit,
        };
        let signer = crate::core::crypto::DeviceKey::from_seed(&[0x6a; 32])?;
        let device = signer.device_id();
        let epoch = KeyEpoch([3; 32]);
        let version = VersionRecord::new(
            FileId([10; 16]),
            Vec::new(),
            "file".into(),
            VersionBody::FileTombstone,
        )?;
        let retire_data = crate::core::wire::records::retirement_preimage(
            device,
            1_000,
            &[version.id],
            RetireReason::Explicit,
        );
        let retire_id = RetirementId(crate::core::helpers::try_bytes_into(
            retire_data
                .derive_blake3(crate::core::format::labels::RETIREMENT_ID)?
                .as_bytes(),
        )?);
        let records = vec![
            IndexRecord::Version(version.clone()),
            IndexRecord::SyncPosition(SyncPosition::default()),
            IndexRecord::PackLocator(PackLocator::single(
                ObjectName::Pack {
                    owner: device,
                    slot: 1,
                    hash: [5; 32],
                    len: 10,
                },
                UnitEncryption {
                    scheme: ContentScheme::V1,
                    epoch,
                    subtree: SubtreeId::ROOT,
                },
                vec![([6; 32], 0, 10)],
            )),
            IndexRecord::Retire {
                id: retire_id,
                targets: vec![version.id],
                reason: RetireReason::Explicit,
                pending_since_ms: 1_000,
                data: retire_data,
            },
            IndexRecord::CancelRetire { id: retire_id },
        ];
        let record_bodies = encode_record_bodies(&records, device)?;
        let record_commits = vec![
            RecordCommit {
                commit_time_ms: 1_000
            };
            records.len()
        ];
        Ok(Segment {
            format: 1,
            vault_id: VaultId([1; 16]),
            device,
            seq: 2,
            prev: Some([2; 32]),
            epoch,
            time_ms: 1_000,
            causality: SegmentCausality {
                base: SourceBase::Anchor([4; 32]),
                authority: SegmentAuthority::default(),
                listed: Vec::new(),
                raw_context: Vec::new(),
            },
            batch: None,
            records,
            record_bodies,
            record_commits,
        })
    }

    #[test]
    fn checkpoint_original_point_projection_matches_every_streamed_kind_and_range() -> Result<()> {
        let decoded = projection_fixture()?;
        let signer = crate::core::crypto::DeviceKey::from_seed(&[0x6a; 32])?;
        let bytes = segment::encode(&decoded, &[9; 32], &signer)?;
        let reference = SegmentRef {
            device: decoded.device,
            seq: decoded.seq,
            hash: segment::segment_hash(&bytes),
        };
        let source = CheckpointSource {
            reference,
            bytes,
            decoded: Some(decoded),
            retained: None,
        };
        let mut counts = [0; 6];
        for projected in source.contributions() {
            let projected = projected?;
            assert_eq!(
                source.contribution_at(projected.kind, projected.contribution.key())?,
                projected
            );
            counts[projected.kind as usize - 1] += 1;
        }
        assert_eq!(counts, [1, 1, 1, 1, 2, 0]);
        Ok(())
    }

    #[test]
    fn checkpoint_inputs_retain_exact_container_length_and_opaque_locator_original() -> Result<()> {
        use chacha20poly1305::{
            XChaCha20Poly1305,
            aead::{Aead, KeyInit, Payload},
        };
        let decoded = projection_fixture()?;
        let signer = crate::core::crypto::DeviceKey::from_seed(&[0x6a; 32])?;
        let bytes = segment::encode(&decoded, &[9; 32], &signer)?;
        let plaintext = XChaCha20Poly1305::new((&[9u8; 32]).into())
            .decrypt(
                crate::core::crypto::aead_nonce(&bytes[120..144])?,
                Payload {
                    msg: &bytes[144..bytes.len() - 64],
                    aad: &bytes[..120],
                },
            )
            .map_err(|_| invalid("Fixture original decryption failed"))?;
        // An authenticated open SegmentContext extension is preserved in the
        // signed container and descriptor even though Segment does not model it.
        let mut payload: crate::core::wire::generated::SegmentPayload =
            crate::core::wire::decode_message(&plaintext)?;
        prost::encoding::bytes::encode(101, &vec![73; 1024], &mut payload.context);
        let plaintext = prost::Message::encode_to_vec(&payload);
        let mut extended = bytes[..144].to_vec();
        let ciphertext = XChaCha20Poly1305::new((&[9u8; 32]).into())
            .encrypt(
                crate::core::crypto::aead_nonce(&bytes[120..144])?,
                Payload {
                    msg: &plaintext,
                    aad: &extended[..120],
                },
            )
            .map_err(|_| invalid("Fixture original encryption failed"))?;
        extended.extend_from_slice(&ciphertext);
        extended.extend_from_slice(&signer.sign(&extended));
        let bytes = extended;
        let decoded = segment::decode(&bytes, &[9; 32])?;
        assert_eq!(
            segment::encode(&decoded, &[9; 32], &signer)?.len(),
            bytes.len()
        );
        let length = bytes.len() as u64;
        let original = decoded.record_body(2)?.body().to_vec();
        let source = CheckpointSource {
            reference: SegmentRef {
                device: decoded.device,
                seq: decoded.seq,
                hash: segment::segment_hash(&bytes),
            },
            bytes,
            decoded: Some(decoded),
            retained: None,
        };
        let mut source_count = 0;
        let mut original_count = 0;
        for item in source.contributions() {
            let item = item?;
            if item.kind == crate::core::index::checkpoint::ContributionKind::SegmentDescriptors {
                let descriptor: crate::core::wire::generated::CheckpointSegmentInput =
                    crate::core::wire::decode_message(item.contribution.value())?;
                assert_eq!(descriptor.source_length_bytes, length);
                source_count += 1;
            } else if item.kind == crate::core::index::checkpoint::ContributionKind::Locators {
                assert_eq!(item.contribution.key().len(), 44);
                let input: crate::core::wire::generated::IndexRecord =
                    crate::core::wire::decode_message(item.contribution.value())?;
                assert_eq!(input.body, original);
                assert_eq!(
                    source.contribution_at(item.kind, item.contribution.key())?,
                    item
                );
                original_count += 1;
            }
        }
        assert_eq!((source_count, original_count), (1, 1));
        Ok(())
    }

    #[test]
    fn checkpoint_source_cut_retries_across_reopen_and_excludes_later_writes() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let vault = Vault::create(directory.path(), "pw")?;
        // Leave these receipts pending: starting the cut must flush them first.
        vault.write_file("first", b"first original")?;
        vault.write_file("second", b"second original")?;
        let publication = vault.reserve_checkpoint_publication()?;
        let cut = vault.start_checkpoint_source_scan(publication)?;
        assert_eq!(cut.frontier, vault.local_frontier()?);
        let originals = vault.export_segments_since(&[])?;
        assert!(originals.len() >= 2);
        vault.write_file("later", b"outside the captured source cut")?;
        vault.flush_pending_records()?;
        assert_eq!(vault.start_checkpoint_source_scan(publication)?, cut);
        let mut seen = Vec::new();
        let mut vault = vault;
        while let Some(delivery) = vault.next_checkpoint_source(publication)? {
            let reference = delivery.reference();
            let expected = originals.iter().find(|(name, _)| {
                matches!(name, ObjectName::Segment { device, seq, hash, .. }
                    if *device == reference.device && *seq == reference.seq && *hash == reference.hash)
            }).unwrap();
            assert_eq!(delivery.original_bytes().unwrap(), expected.1);
            assert_eq!(
                vault
                    .next_checkpoint_source(publication)?
                    .unwrap()
                    .original_bytes()
                    .unwrap(),
                expected.1
            );
            for ordinal in 0..delivery.record_count() {
                let input: crate::core::wire::generated::IndexRecord =
                    crate::core::wire::decode_message(&delivery.record_input(ordinal)?)?;
                assert_eq!(input.body, delivery.original_record(ordinal)?);
            }
            vault.close()?;
            vault = Vault::open(directory.path(), "pw")?;
            assert_eq!(
                vault
                    .next_checkpoint_source(publication)?
                    .unwrap()
                    .original_bytes()
                    .unwrap(),
                expected.1
            );
            assert!(vault.acknowledge_checkpoint_source(publication, reference)?);
            assert!(!vault.acknowledge_checkpoint_source(publication, reference)?);
            seen.push(reference);
        }
        assert_eq!(seen.len(), originals.len());
        vault.close()?;
        let reopened = Vault::open(directory.path(), "pw")?;
        assert!(reopened.next_checkpoint_source(publication)?.is_none());
        assert_eq!(
            reopened.read_file("later")?,
            b"outside the captured source cut"
        );
        reopened.fsck(true)?;
        Ok(())
    }

    #[test]
    #[cfg(feature = "sync")]
    fn publication_schedule_excludes_a_tip_removed_from_the_author_chain() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let vault = Vault::create(directory.path(), "pw")?;
        vault.write_file("file", b"body")?;
        let publication = vault.reserve_checkpoint_publication()?;
        let cut = vault.start_checkpoint_source_scan(publication)?;
        assert_eq!(
            vault.checkpoint_publication_covered_frontier(publication)?,
            cut.frontier
        );
        let [tip] = cut.frontier.as_slice() else {
            return Err(Error::Aborted);
        };
        {
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            tx.remove_raw(Table::SegmentHashes, &segment_key(&tip.device, tip.seq))?;
            tx.commit()?;
        }
        assert!(
            vault
                .checkpoint_publication_covered_frontier(publication)?
                .is_empty()
        );
        assert!(vault.start_checkpoint_source_scan(publication).is_err());
        Ok(())
    }

    #[test]
    fn checkpoint_source_scan_requires_originals_and_exact_acknowledgements() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let vault = Vault::create(directory.path(), "pw")?;
        vault.write_file("file", b"body")?;
        let publication = vault.reserve_checkpoint_publication()?;
        let cut = vault.start_checkpoint_source_scan(publication)?;
        let genesis = vault.next_checkpoint_source(publication)?.unwrap();
        let mut wrong = genesis.reference();
        wrong.seq += 1;
        assert!(
            vault
                .acknowledge_checkpoint_source(publication, wrong)
                .is_err()
        );
        assert_eq!(
            vault
                .next_checkpoint_source(publication)?
                .unwrap()
                .reference(),
            genesis.reference()
        );
        // The permanent permission original remains usable when its duplicate
        // ordinary body has already been collected.
        {
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            tx.remove_raw(
                Table::Segments,
                &segment_key(&genesis.reference().device, 1),
            )?;
            tx.commit()?;
        }
        assert_eq!(
            vault
                .next_checkpoint_source(publication)?
                .unwrap()
                .original_bytes()
                .unwrap(),
            genesis.original_bytes().unwrap()
        );
        vault.acknowledge_checkpoint_source(publication, genesis.reference())?;
        let file = vault.next_checkpoint_source(publication)?.unwrap();
        let reference = file.reference();
        assert_eq!(reference, cut.frontier[0]);
        let row_key = segment_key(&reference.device, reference.seq);
        let saved_scan = {
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            let saved = tx.get_raw(Table::Settings, &key(publication))?.unwrap();
            tx.remove_raw(Table::Segments, &row_key)?;
            tx.commit()?;
            saved
        };
        assert!(vault.next_checkpoint_source(publication).is_err());
        assert!(
            vault
                .acknowledge_checkpoint_source(publication, reference)
                .is_err()
        );
        {
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            assert_eq!(
                tx.get_raw(Table::Settings, &key(publication))?.unwrap(),
                saved_scan
            );
            tx.put_plain(
                Table::Segments,
                &row_key,
                &file.original_bytes().unwrap().to_vec(),
            )?;
            tx.commit()?;
        }
        assert_eq!(
            vault
                .next_checkpoint_source(publication)?
                .unwrap()
                .original_bytes()
                .unwrap(),
            file.original_bytes().unwrap()
        );
        vault.acknowledge_checkpoint_source(publication, reference)?;
        assert!(vault.next_checkpoint_source(publication)?.is_none());
        vault.fsck(true)?;
        Ok(())
    }

    #[test]
    fn checkpoint_source_scan_traverses_multiple_authors_and_original_record_kinds() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let a = Vault::create(directory.path().join("a"), "pw")?;
        let pending = PendingDevice::new("peer")?;
        let bundle = a.enroll_device(&pending.request()?)?;
        let b = pending.complete(
            directory.path().join("b"),
            "pw",
            &bundle,
            crate::core::LogicalArtifactLimits::default(),
        )?;
        b.write_file("peer-file", b"peer original")?;
        b.flush_pending_records()?;
        for (_, bytes) in b.export_segments_since(&[])? {
            a.import_segment(&bytes)?;
        }
        a.write_file("own-file", b"own original")?;
        let publication = a.reserve_checkpoint_publication()?;
        let cut = a.start_checkpoint_source_scan(publication)?;
        assert_eq!(cut.frontier.len(), 2);
        let mut authors = std::collections::BTreeSet::new();
        let mut records = 0;
        while let Some(source) = a.next_checkpoint_source(publication)? {
            authors.insert(source.reference().device);
            for ordinal in 0..source.record_count() {
                let input: crate::core::wire::generated::IndexRecord =
                    crate::core::wire::decode_message(&source.record_input(ordinal)?)?;
                assert_eq!(input.body, source.original_record(ordinal)?);
                records += 1;
            }
            a.acknowledge_checkpoint_source(publication, source.reference())?;
        }
        assert_eq!(
            authors.into_iter().collect::<Vec<_>>(),
            cut.frontier.iter().map(|r| r.device).collect::<Vec<_>>()
        );
        assert!(records >= 4);
        a.fsck(true)?;
        Ok(())
    }

    #[test]
    #[ignore = "Stage B: native checkpoint source-cut reconstruction"]
    fn checkpoint_source_cut_excludes_incomplete_atomic_groups() -> Result<()> {
        use crate::core::index::{FileId, VersionBody, VersionRecord};
        let directory = tempfile::tempdir()?;
        let a = Vault::create(directory.path().join("a"), "pw")?;
        let pending = PendingDevice::new("peer")?;
        let bundle = a.enroll_device(&pending.request()?)?;
        let b = pending.complete(
            directory.path().join("b"),
            "pw",
            &bundle,
            crate::core::LogicalArtifactLimits::default(),
        )?;
        let before = a.local_frontier()?;
        let records = (0..=512)
            .map(|n| {
                Ok(IndexRecord::Version(VersionRecord::new(
                    FileId::random(),
                    Vec::new(),
                    format!("atomic-{n}"),
                    VersionBody::FileTombstone,
                )?))
            })
            .collect::<Result<Vec<_>>>()?;
        {
            let mut inner = b.lock_inner()?;
            let time = inner.clock.now_ms();
            let bytes =
                crate::core::vault::test_record_payload_bytes(&records, inner.device_id, time)?;
            inner.write_options.publisher.segment_target_bytes = bytes * 3 / 5;
            inner.commit_with_time(records, Some(time))?;
        }
        let positions = before.iter().map(|r| (r.device, r.seq)).collect::<Vec<_>>();
        let sources = b.export_segments_since(&positions)?;
        assert_eq!(sources.len(), 2);
        a.import_segment(&sources[0].1)?;
        assert!(
            a.local_frontier()?
                .iter()
                .any(|r| r.device == b.device_id().unwrap())
        );
        let first = a.reserve_checkpoint_publication()?;
        let cut = a.start_checkpoint_source_scan(first)?;
        assert_eq!(cut.frontier, before);
        while let Some(source) = a.next_checkpoint_source(first)? {
            assert_ne!(source.reference().device, b.device_id()?);
            a.acknowledge_checkpoint_source(first, source.reference())?;
        }
        a.import_segment(&sources[1].1)?;
        let second = a.reserve_checkpoint_publication()?;
        let complete_cut = a.start_checkpoint_source_scan(second)?;
        assert_eq!(complete_cut.frontier, a.local_frontier()?);
        let mut parts = Vec::new();
        while let Some(source) = a.next_checkpoint_source(second)? {
            if source.reference().device == b.device_id()? {
                parts.push(source.segment().unwrap().batch.unwrap().part);
            }
            a.acknowledge_checkpoint_source(second, source.reference())?;
        }
        assert_eq!(parts, vec![1, 2]);
        assert_eq!(a.start_checkpoint_source_scan(first)?, cut);
        a.fsck(true)?;
        Ok(())
    }
}
