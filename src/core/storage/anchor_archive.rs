//! Closed local representation of an admitted anchor and successor configuration.
use super::metadata_store::{Table, TxRead, WriteTx};
use crate::core::index::{
    DeviceId, IndexRecord, Segment, SegmentRef, SourceBase,
    finality::format_anchor::{FormatAnchor, configuration_digest},
    membership::{AuthorityEvent, TrustAnchor},
};
use crate::core::wire::{WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;
use std::collections::BTreeMap;

#[derive(Clone, Debug)]
pub(in crate::core) struct ArchiveRow {
    pub proof: FormatAnchor,
    pub configuration: Vec<DeviceId>,
}

/// Verify a portable proof chain without reading or advancing a local anchor head.
pub(crate) struct ArchivedChain {
    anchor: TrustAnchor,
    previous: [u8; 32],
    finalized_epoch_ms: u64,
    frontier: Vec<SegmentRef>,
    signers: Vec<DeviceId>,
    cuts: Vec<Vec<SegmentRef>>,
    tips: Vec<Vec<crate::core::index::AuthorityRef>>,
    identities: Vec<[u8; 32]>,
    verified_rows: Vec<(ArchiveRow, Vec<DeviceId>)>,
    closures: BTreeMap<DeviceId, Vec<(usize, SegmentRef)>>,
    upgraded: bool,
}

impl ArchivedChain {
    pub(in crate::core) fn new(anchor: TrustAnchor, genesis_time_epoch_ms: u64) -> Self {
        Self {
            anchor,
            previous: anchor.genesis_hash,
            finalized_epoch_ms: genesis_time_epoch_ms,
            frontier: vec![SegmentRef {
                device: anchor.genesis_device,
                seq: 1,
                hash: anchor.genesis_hash,
            }],
            signers: vec![anchor.genesis_device],
            cuts: Vec::new(),
            tips: Vec::new(),
            identities: Vec::new(),
            verified_rows: Vec::new(),
            closures: BTreeMap::new(),
            upgraded: false,
        }
    }

    pub(in crate::core) fn verify_link(
        &mut self,
        proof: &FormatAnchor,
        events: &[AuthorityEvent],
    ) -> Result<()> {
        let candidate = &proof.candidate;
        if self.upgraded {
            return Err(Error::Corrupted(
                "Cannot extend a Format-1 anchor chain past a terminal upgrade anchor".into(),
            ));
        }
        let height = u64::try_from(self.cuts.len())
            .ok()
            .and_then(|length| length.checked_add(1))
            .ok_or_else(|| Error::Corrupted("Archive height overflow".into()))?;
        if candidate.vault_id != self.anchor.vault_id
            || candidate.height != height
            || candidate.previous_anchor != self.previous
            || candidate.finalized_epoch_ms < self.finalized_epoch_ms
        {
            return Err(Error::Corrupted(
                "Checkpoint archived anchor does not extend its chain".into(),
            ));
        }
        require_frontier_extends(&self.frontier, &candidate.frontier)?;
        let tips: BTreeMap<_, _> = events
            .iter()
            .map(|event| {
                (
                    event.device,
                    crate::core::index::AuthorityRef {
                        device: event.device,
                        authority_seq: event.authority.sequence,
                        segment_seq: event.seq,
                        hash: event.hash,
                    },
                )
            })
            .collect();
        if !tips
            .into_values()
            .eq(candidate.authority_tips.iter().copied())
        {
            return Err(Error::Corrupted(
                "Archived authority tips differ from the anchor cut".into(),
            ));
        }
        let (required, next) =
            crate::core::index::membership::finality::required_signers_with_history(
                &self.anchor,
                &self.signers,
                &self.frontier,
                &candidate.frontier,
                events,
                &self.cuts,
            )?;
        if configuration_digest(self.anchor.vault_id, &next)? != candidate.configuration_digest {
            return Err(Error::Corrupted(
                "Checkpoint archived anchor configuration differs".into(),
            ));
        }
        if candidate.upgrade_to_format >= 2 {
            let mut next_cuts = self.cuts.clone();
            next_cuts.push(candidate.frontier.clone());
            let cut_membership = crate::core::index::MembershipView::rebuild_finalized(
                &self.anchor,
                events,
                &next_cuts,
            )?;
            cut_membership.validate_upgrade_to_format(candidate.upgrade_to_format)?;
        }
        proof.verify(&required)?;
        if candidate.upgrade_to_format >= 2 {
            self.upgraded = true;
        }
        let identity = candidate.hash()?;
        let dormant = crate::core::index::membership::finality::effective_dormancy_at_cut(
            &self.anchor,
            &candidate.frontier,
            events,
            &self.cuts,
            None,
        )?;
        for event in dormant {
            let IndexRecord::MemberDormant(value) = event.record else {
                unreachable!("Effective dormancy only returns declarations");
            };
            let position = candidate
                .frontier
                .iter()
                .find(|tip| tip.device == value.device)
                .ok_or_else(|| {
                    Error::Corrupted("Archived dormant author is absent from cut".into())
                })?;
            let history = self.closures.entry(value.device).or_default();
            if history
                .last()
                .is_none_or(|(_, previous)| previous != position)
            {
                history.push((self.cuts.len(), *position));
            }
        }
        self.previous = identity;
        self.identities.push(identity);
        self.verified_rows.push((
            ArchiveRow {
                proof: proof.clone(),
                configuration: next.clone(),
            },
            required,
        ));
        self.finalized_epoch_ms = candidate.finalized_epoch_ms;
        self.signers = next;
        self.frontier.clone_from(&candidate.frontier);
        self.cuts.push(self.frontier.clone());
        self.tips.push(candidate.authority_tips.clone());
        Ok(())
    }

    /// The complete cut of the last verified anchor, or the empty genesis cut:
    /// the predecessor cut against which the next archived candidate resolves.
    pub(in crate::core) fn head_cut(&self) -> crate::core::index::BaseCut {
        match (self.cuts.last(), self.tips.last()) {
            (Some(frontier), Some(tips)) => crate::core::index::BaseCut {
                frontier: frontier.clone(),
                authority_tips: tips.clone(),
            },
            _ => Default::default(),
        }
    }

    /// The complete cut of a verified base, or the empty genesis cut.
    pub(in crate::core) fn cut_of(&self, base: SourceBase) -> Result<crate::core::index::BaseCut> {
        match base {
            SourceBase::Genesis => Ok(Default::default()),
            SourceBase::Anchor(hash) if hash == self.anchor.genesis_hash => Ok(Default::default()),
            SourceBase::Anchor(hash) => {
                let index = self
                    .identities
                    .iter()
                    .position(|identity| *identity == hash)
                    .ok_or_else(|| {
                        Error::Corrupted("Archived source base is not verified".into())
                    })?;
                Ok(crate::core::index::BaseCut {
                    frontier: self.cuts[index].clone(),
                    authority_tips: self.tips[index].clone(),
                })
            }
        }
    }

    /// The complete past and permission context of an archived source.
    pub(in crate::core) fn complete(
        &self,
        source: &Segment,
    ) -> Result<(Vec<SegmentRef>, crate::core::index::SegmentAuthority)> {
        let cut = self.cut_of(source.causality.base)?;
        let past = crate::core::index::causality::segment_past(source, &cut)?;
        let authority = source
            .causality
            .authority
            .restore(source.device, &cut.authority_tips)?;
        crate::core::index::authority::validate_complete(source, &authority, &past)?;
        Ok((past, authority))
    }

    pub(in crate::core) fn required_signers(
        &self,
        candidate: &crate::core::index::finality::AnchorCandidate,
        events: &[AuthorityEvent],
    ) -> Result<Vec<DeviceId>> {
        crate::core::index::membership::finality::required_signers_with_history(
            &self.anchor,
            &self.signers,
            &self.frontier,
            &candidate.frontier,
            events,
            &self.cuts,
        )
        .map(|(required, _)| required)
    }

    pub(in crate::core) fn authorize_candidate_carrier(
        &self,
        candidate: &crate::core::index::finality::AnchorCandidate,
        events: &[AuthorityEvent],
        source: &Segment,
    ) -> Result<bool> {
        let required = self.required_signers(candidate, events)?;
        let signed = candidate.signed()?;
        if !required.contains(&source.device)
            || candidate
                .frontier
                .iter()
                .any(|tip| tip.device == source.device && tip.seq >= source.seq)
            || source.causality.base != SourceBase::Anchor(candidate.previous_anchor)
            || !source.records.iter().any(
                |record| matches!(record, IndexRecord::AnchorCandidate(value) if *value == signed),
            )
        {
            return Ok(false);
        }
        self.validate_source(source)?;
        let view = crate::core::index::membership::MembershipView::rebuild_finalized(
            &self.anchor,
            events,
            &self.cuts,
        )?;
        Ok(view.can_rotate_epoch(&source.device))
    }

    /// Return a closed position only if the head still ends at that exact position.
    pub(in crate::core) fn closed_tip(&self, device: DeviceId) -> Option<SegmentRef> {
        let (_, closed) = self.closures.get(&device)?.last()?;
        self.frontier.contains(closed).then_some(*closed)
    }

    pub(in crate::core) fn candidates(
        &self,
    ) -> impl Iterator<Item = &crate::core::index::finality::AnchorCandidate> {
        self.verified_rows
            .iter()
            .map(|(row, _)| &row.proof.candidate)
    }

    /// Authenticate the local prefix against the independently verified archive.
    pub(in crate::core) fn local_prefix_height(&self, tx: &impl TxRead) -> Result<u64> {
        let previous = head(tx)?.map_or(0, |row| row.proof.candidate.height);
        let height = self
            .verified_rows
            .last()
            .map_or(0, |(row, _)| row.proof.candidate.height);
        if previous > height {
            return Err(Error::Corrupted(
                "Checkpoint anchor chain would roll back the local head".into(),
            ));
        }
        for (row, _) in self
            .verified_rows
            .iter()
            .take_while(|(row, _)| row.proof.candidate.height <= previous)
        {
            let existing = at_height(tx, row.proof.candidate.height)?
                .ok_or_else(|| Error::Corrupted("Local checkpoint chain has a hole".into()))?;
            if existing.proof != row.proof || existing.configuration != row.configuration {
                return Err(Error::Corrupted(
                    "Checkpoint archive differs from the admitted chain".into(),
                ));
            }
        }
        Ok(previous)
    }

    /// Install the missing suffix of an independently verified chain.
    /// Return the existing prefix height so live activation can preserve its local effects.
    pub(in crate::core) fn install_checkpoint_chain(
        &self,
        tx: &WriteTx<'_>,
        admitted_epoch_ms: Option<u64>,
    ) -> Result<u64> {
        let previous = self.local_prefix_height(tx)?;
        for (row, required) in self
            .verified_rows
            .iter()
            .filter(|(row, _)| row.proof.candidate.height > previous)
        {
            insert_verified_row(tx, row, required, admitted_epoch_ms)?;
        }
        // Archive closure indices are zero-based. An existing prefix keeps its
        // local closure state unless the verified suffix adds a later closure.
        for history in self.closures.values() {
            if let Some((index, position)) = history.last()
                && (*index as u64) >= previous
            {
                put_closed_position(tx, *position)?;
            }
        }
        Ok(previous)
    }

    /// Verify the private anchor chain and report replaced closure rows.
    pub(in crate::core) fn verify_shadow_chain(
        &self,
        source: &impl TxRead,
        target: &impl TxRead,
    ) -> Result<std::collections::BTreeSet<Vec<u8>>> {
        let height = self
            .verified_rows
            .last()
            .map_or(0, |(row, _)| row.proof.candidate.height);
        if self.local_prefix_height(target)? != height {
            return Err(Error::Corrupted(
                "Private checkpoint anchor chain differs".into(),
            ));
        }
        let previous = head_header(source)?.map_or(0, |head| head.height);
        let mut closures = std::collections::BTreeSet::new();
        for (&device, history) in &self.closures {
            let Some((_, position)) = history
                .last()
                .filter(|(index, _)| *index as u64 >= previous)
            else {
                continue;
            };
            if closed_position(target, device)? != Some(*position) {
                return Err(Error::Corrupted(
                    "Private checkpoint closure differs".into(),
                ));
            }
            closures.insert([CLOSED_POSITION_PREFIX, &device.0].concat());
        }
        Ok(closures)
    }

    /// Validate an archived source and return the complete cut of its base.
    pub(in crate::core) fn source_cut(
        &self,
        source: &Segment,
    ) -> Result<crate::core::index::BaseCut> {
        self.validate_source(source)?;
        self.cut_of(source.causality.base)
    }

    pub(in crate::core) fn validate_source(&self, source: &Segment) -> Result<()> {
        if source.vault_id != self.anchor.vault_id {
            return Err(Error::Corrupted(
                "Archived source belongs to another vault".into(),
            ));
        }
        let base = source.causality.base;
        base.validate_source(source)?;
        let index = match base {
            SourceBase::Genesis => None,
            SourceBase::Anchor(hash) if hash == self.anchor.genesis_hash => None,
            SourceBase::Anchor(hash) => Some(
                self.identities
                    .iter()
                    .position(|identity| *identity == hash)
                    .ok_or_else(|| {
                        Error::Corrupted("Archived source base is not verified".into())
                    })?,
            ),
        };
        self.complete(source)?;
        for (ordinal, record) in source.records.iter().enumerate() {
            if !matches!(record, IndexRecord::MemberActive) {
                continue;
            }
            if ordinal != 0
                || !index.is_some_and(|index| {
                    self.closures.get(&source.device).is_some_and(|history| {
                        history.iter().any(|(closed_at, closed)| {
                            *closed_at <= index
                                && closed.seq.checked_add(1) == Some(source.seq)
                                && source.prev == Some(closed.hash)
                        })
                    })
                })
            {
                return Err(Error::Corrupted(
                    "Archived member return does not extend a verified closure".into(),
                ));
            }
        }
        Ok(())
    }

    pub(in crate::core) fn rebuild_membership(
        &self,
        events: &[AuthorityEvent],
        cut: Option<&[SegmentRef]>,
    ) -> Result<crate::core::index::membership::MembershipView> {
        self.rebuild_membership_cached(events, cut, None)
    }

    pub(in crate::core) fn rebuild_membership_cached(
        &self,
        events: &[AuthorityEvent],
        cut: Option<&[SegmentRef]>,
        cache: Option<&mut crate::core::index::membership::finality::FrozenMembershipCache>,
    ) -> Result<crate::core::index::membership::MembershipView> {
        let cuts = if let Some(cut) = cut {
            let count = self
                .cuts
                .iter()
                .take_while(|base| require_frontier_extends(base, cut).is_ok())
                .count();
            &self.cuts[..count]
        } else {
            &self.cuts
        };
        crate::core::index::membership::MembershipView::rebuild_finalized_cached(
            &self.anchor,
            events,
            cuts,
            cache,
        )
    }

    pub(in crate::core) fn stage_source_bases(&self, tx: &WriteTx<'_>) -> Result<()> {
        for (hash, (row, _)) in self.identities.iter().zip(&self.verified_rows) {
            let key = [STAGED_SOURCE_BASE, hash.as_slice()].concat();
            if let Some(previous) = tx.get_sealed::<ArchiveRow>(Table::Settings, &key)? {
                if previous.proof != row.proof
                    || previous.proof.candidate.cut() != row.proof.candidate.cut()
                {
                    return Err(Error::Corrupted("Staged source base differs".into()));
                }
            } else {
                tx.put_sealed(Table::Settings, &key, row)?;
            }
        }
        Ok(())
    }

    pub(in crate::core) fn require_claim_base(
        &self,
        base: [u8; 32],
        cut: &[SegmentRef],
    ) -> Result<()> {
        if base == self.anchor.genesis_hash {
            return require_frontier_extends(
                &[SegmentRef {
                    device: self.anchor.genesis_device,
                    seq: 1,
                    hash: self.anchor.genesis_hash,
                }],
                cut,
            );
        }
        require_frontier_extends(self.proven_frontier(base)?, cut)
    }

    /// Highest verified anchor height in this chain (0 when empty).
    #[cfg(feature = "sync")]
    pub(crate) fn head_height(&self) -> u64 {
        self.verified_rows.len() as u64
    }

    /// Retrieve the certified voters at a specific historical cut.
    pub(in crate::core) fn proof_at_height(&self, height: u64) -> Option<&FormatAnchor> {
        let index = usize::try_from(height.checked_sub(1)?).ok()?;
        self.verified_rows.get(index).map(|(row, _)| &row.proof)
    }

    /// Return the candidate whose portable proof was verified for this identity.
    pub(in crate::core) fn proven_candidate(
        &self,
        identity: [u8; 32],
    ) -> Result<&crate::core::index::finality::AnchorCandidate> {
        self.identities
            .iter()
            .position(|hash| *hash == identity)
            .map(|position| &self.verified_rows[position].0.proof.candidate)
            .ok_or_else(|| {
                Error::Corrupted("Checkpoint base is outside the verified archive".into())
            })
    }

    /// Return the cut of an anchor whose portable proof was verified.
    pub(in crate::core) fn proven_frontier(&self, identity: [u8; 32]) -> Result<&[SegmentRef]> {
        Ok(&self.proven_candidate(identity)?.frontier)
    }

    /// Whether the cuts of this chain cover `position`, as for an admitted one.
    pub(in crate::core) fn covers(&self, position: SegmentRef) -> Result<bool> {
        let cuts = self.verified_rows.iter().rev();
        covered_by(
            cuts.map(|(row, _)| Ok(row.proof.candidate.frontier.clone())),
            &[position],
        )
    }

    pub(in crate::core) fn contains(&self, identity: [u8; 32]) -> bool {
        self.identities.contains(&identity)
    }

    pub(in crate::core) fn require_base(&self, base: [u8; 32], cut: &[SegmentRef]) -> Result<()> {
        if self.previous != base {
            return Err(Error::Corrupted(
                "Checkpoint anchor archive does not reach its base".into(),
            ));
        }
        if !self.cuts.is_empty() {
            require_frontier_extends(&self.frontier, cut)?;
        }
        Ok(())
    }
}

const STAGED_SOURCE_BASE: &[u8] = b"checkpoint-archived-source-base/v1/";

/// Use a staged base only for an exact original retained in the bootstrap proof.
pub(in crate::core) fn staged_proof_cut(
    tx: &impl TxRead,
    base: [u8; 32],
    source: SegmentRef,
) -> Result<Option<crate::core::index::BaseCut>> {
    if head_header(tx)?.is_some() {
        return Ok(None);
    }
    let position = super::metadata_store::segment_key(&source.device, source.seq);
    let Some(bytes) = tx.get_plain::<Vec<u8>>(Table::BootstrapSources, &position)? else {
        return Ok(None);
    };
    if crate::core::index::segment::segment_hash(&bytes) != source.hash {
        return Err(Error::Corrupted("Staged source original differs".into()));
    }
    read_staged_source_cut(tx, base)
}

pub(in crate::core) fn read_staged_source_cut(
    tx: &impl TxRead,
    base: [u8; 32],
) -> Result<Option<crate::core::index::BaseCut>> {
    let key = [STAGED_SOURCE_BASE, base.as_slice()].concat();
    tx.get_sealed::<ArchiveRow>(Table::Settings, &key)?
        .map(|row| {
            let candidate = &row.proof.candidate;
            if candidate.hash()? != base || candidate.vault_id != tx.identity()?.vault_id {
                return Err(Error::Corrupted(
                    "Staged source base identity differs".into(),
                ));
            }
            Ok(candidate.cut())
        })
        .transpose()
}

pub(in crate::core) fn read_staged_source_frontier(
    tx: &impl TxRead,
    base: [u8; 32],
) -> Result<Option<Vec<SegmentRef>>> {
    Ok(read_staged_source_cut(tx, base)?.map(|cut| cut.frontier))
}

const ADMITTED_TIME_PREFIX: &[u8] = b"anchor-admitted-epoch-ms/v1/";
pub(in crate::core) const CLOSED_POSITION_PREFIX: &[u8] = b"anchor-closed-position/v1/";

/// A chain position closed by an admitted anchor.
pub(in crate::core) fn closed_position(
    tx: &impl TxRead,
    device: DeviceId,
) -> Result<Option<crate::core::index::SegmentRef>> {
    let key = [CLOSED_POSITION_PREFIX, device.0.as_slice()].concat();
    tx.get_sealed::<Vec<u8>>(super::metadata_store::Table::Settings, &key)?
        .map(|bytes| {
            let value: crate::core::wire::generated::SegmentRef =
                crate::core::wire::decode_message(&bytes)?;
            let position = crate::core::wire::index::segment_ref_from_proto(&value)?;
            if position.device != device || position.seq == 0 || value.encode_to_vec() != bytes {
                return Err(Error::Corrupted(
                    "Closed position differs from its device".into(),
                ));
            }
            Ok(position)
        })
        .transpose()
}

/// Persist a closed position in the anchor admission transaction.
pub(in crate::core) fn close_position(
    tx: &super::metadata_store::WriteTx<'_>,
    position: crate::core::index::SegmentRef,
) -> Result<()> {
    if position.seq == 0 {
        return Err(Error::Corrupted("Closed position sequence is zero".into()));
    }
    if let Some(prior) = closed_position(tx, position.device)? {
        if prior == position {
            return Ok(());
        }
        if position.seq <= prior.seq {
            return Err(Error::Corrupted(
                "Closed position would move backwards".into(),
            ));
        }
        let seq = prior
            .seq
            .checked_add(1)
            .ok_or_else(|| Error::Corrupted("Closed position sequence overflow".into()))?;
        let key = super::metadata_store::segment_key(&position.device, seq);
        let bytes = tx
            .get_plain::<Vec<u8>>(super::metadata_store::Table::Segments, &key)?
            .ok_or_else(|| Error::Corrupted("A later closure has no accepted return".into()))?;
        let header = crate::core::index::segment::verify_signature(&bytes)?;
        let keys: std::collections::BTreeMap<_, _> = tx.epoch_keys()?.into_iter().collect();
        let epoch_key = keys
            .get(&header.epoch)
            .ok_or_else(|| Error::Corrupted("Return key is unavailable".into()))?;
        let source = crate::core::index::segment::decode_from_epoch_keys(
            &bytes,
            &crate::core::index::segment::index_key(epoch_key),
            Some(tx.identity()?.genesis_key_epoch),
            &keys,
            &crate::core::index::manifest::UnresolvedPages,
        )?;
        if !matches!(
            source.records.first(),
            Some(crate::core::index::IndexRecord::MemberActive)
        ) {
            return Err(Error::Corrupted(
                "A later closure has no accepted return".into(),
            ));
        }
        super::finality::validate_active_records(tx, &source)?;
        if tx
            .segment_meta(&position.device, position.seq)?
            .is_none_or(|meta| meta.hash != position.hash)
        {
            return Err(Error::Corrupted(
                "Later closure is not on the accepted chain".into(),
            ));
        }
    }
    put_closed_position(tx, position)
}

fn put_closed_position(tx: &WriteTx<'_>, position: SegmentRef) -> Result<()> {
    let key = [CLOSED_POSITION_PREFIX, position.device.0.as_slice()].concat();
    let body = crate::core::wire::index::segment_ref_to_proto(&position).encode_to_vec();
    tx.put_sealed(Table::Settings, &key, &body)
}

/// Read the local admission instant that starts this device's retention waits.
pub(in crate::core) fn admitted_epoch_ms(
    tx: &impl TxRead,
    candidate_hash: [u8; 32],
) -> Result<u64> {
    let key = [ADMITTED_TIME_PREFIX, candidate_hash.as_slice()].concat();
    tx.get_sealed::<u64>(super::metadata_store::Table::Settings, &key)?
        .ok_or_else(|| Error::Corrupted("Anchor admission time is missing".into()))
}

/// Advance the admission instant immediately before committing the replay.
pub(in crate::core) fn finish_admission(
    tx: &super::metadata_store::WriteTx<'_>,
    candidate_hash: [u8; 32],
    now_epoch_ms: u64,
) -> Result<()> {
    finish_admission_inner(tx, candidate_hash, now_epoch_ms, false)
}

/// Advance waits when all newly finalized bodies are held until after commit.
pub(in crate::core) fn finish_admission_deferred(
    tx: &super::metadata_store::WriteTx<'_>,
    candidate_hash: [u8; 32],
    now_epoch_ms: u64,
) -> Result<()> {
    finish_admission_inner(tx, candidate_hash, now_epoch_ms, true)
}

fn finish_admission_inner(
    tx: &super::metadata_store::WriteTx<'_>,
    candidate_hash: [u8; 32],
    now_epoch_ms: u64,
    release_deferred: bool,
) -> Result<()> {
    let prior = admitted_epoch_ms(tx, candidate_hash)?;
    let admitted = prior.max(now_epoch_ms);
    super::anchor_retirements::advance_admission(
        tx,
        candidate_hash,
        prior,
        admitted,
        release_deferred,
    )?;
    let key = [ADMITTED_TIME_PREFIX, candidate_hash.as_slice()].concat();
    tx.put_sealed(super::metadata_store::Table::Settings, &key, &admitted)
}
impl WireValue for ArchiveRow {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        if configuration_digest(self.proof.candidate.vault_id, &self.configuration)?
            != self.proof.candidate.configuration_digest
        {
            return Err(Error::Corrupted(
                "Anchor archive configuration digest differs".into(),
            ));
        }
        let candidate = &self.proof.candidate;
        let bytes = pb::LocalAnchorRow {
            anchor: self.proof.canonical_bytes()?,
            configuration: self
                .configuration
                .iter()
                .map(|signer| signer.0.to_vec())
                .collect(),
            cut: candidate
                .frontier
                .iter()
                .map(crate::core::wire::index::segment_ref_to_proto)
                .collect(),
            authority_tips: candidate
                .authority_tips
                .iter()
                .map(|tip| tip.to_proto())
                .collect::<Result<_>>()?,
        }
        .encode_to_vec();
        if bytes.len() > 64 * 1024 * 1024 {
            return Err(Error::Corrupted(
                "Local anchor row exceeds its bound".into(),
            ));
        }
        Ok(bytes)
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 64 * 1024 * 1024 {
            return Err(Error::Corrupted(
                "Local anchor row exceeds its bound".into(),
            ));
        }
        let row: pb::LocalAnchorRow = crate::core::wire::decode_message(bytes)?;
        let frontier = row
            .cut
            .iter()
            .map(crate::core::wire::index::segment_ref_from_proto)
            .collect::<Result<Vec<_>>>()?;
        let authority_tips = row
            .authority_tips
            .iter()
            .map(crate::core::index::AuthorityRef::from_proto)
            .collect::<Result<Vec<_>>>()?;
        let value = Self {
            proof: FormatAnchor::from_canonical_with(&row.anchor, |signed| {
                crate::core::index::finality::AnchorCandidate::from_retained(
                    &signed.canonical_bytes()?,
                    frontier,
                    authority_tips,
                )
            })?,
            configuration: row
                .configuration
                .iter()
                .map(|bytes| crate::core::helpers::try_bytes_into(bytes).map(DeviceId))
                .collect::<Result<_>>()?,
        };
        if value.encode_wire()? != bytes {
            return Err(Error::Corrupted("Noncanonical local anchor row".into()));
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::crypto::DeviceKey;
    use crate::core::index::{
        ObjectName, SegmentRef, VaultId,
        finality::{AnchorCandidate, format_vote::FormatVote},
    };
    #[test]
    fn row_binds_signer_configuration_and_exact_archive() -> Result<()> {
        let key = DeviceKey::from_seed(&[21; 32])?;
        let author = key.device_id();
        let vault = VaultId([1; 16]);
        let candidate = AnchorCandidate {
            vault_id: vault,
            previous_anchor: [2; 32],
            height: 1,
            checkpoint: ObjectName::Checkpoint {
                publisher: author,
                publication_seq: 1,
                hash: [3; 32],
                len: 4,
            },
            frontier: vec![SegmentRef {
                device: author,
                seq: 1,
                hash: [5; 32],
            }],
            authority_tips: Vec::new(),
            configuration_digest: configuration_digest(vault, &[author])?,
            finalized_epoch_ms: 6,
            compacted_versions: Vec::new(),
            head_bitmap_pages: Default::default(),
            retired_bitmap_pages: Default::default(),
            released_bitmap_pages: Default::default(),
            compacted_packs: Vec::new(),
            plans: Vec::new(),
            upgrade_to_format: 0,
            listed: Default::default(),
        };
        let vote = FormatVote::sign(
            &key,
            vault,
            candidate.previous_anchor,
            candidate.hash()?,
            false,
        )?;
        let row = ArchiveRow {
            proof: FormatAnchor {
                candidate,
                votes: vec![(author, vote)],
            },
            configuration: vec![author],
        };
        let bytes = row.encode_wire()?;
        let decoded = ArchiveRow::decode_wire(&bytes)?;
        assert_eq!(decoded.proof, row.proof);
        assert_eq!(decoded.configuration, row.configuration);
        let mut altered = row.clone();
        altered.configuration.clear();
        assert!(altered.encode_wire().is_err());
        let mut extra = bytes;
        extra.extend_from_slice(&[0x98, 0x06, 1]);
        assert!(ArchiveRow::decode_wire(&extra).is_err());
        Ok(())
    }
}

pub(in crate::core) struct Head {
    pub(in crate::core) height: u64,
    pub(in crate::core) hash: [u8; 32],
}
impl WireValue for Head {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        if self.height == 0 {
            return Err(Error::Corrupted("Anchor head height is zero".into()));
        }
        Ok(pb::LocalAnchorHead {
            height: self.height,
            anchor: Some(crate::core::wire::index::digest_to_proto(&self.hash)),
        }
        .encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let p: pb::LocalAnchorHead = crate::core::wire::decode_message(bytes)?;
        let head = Self {
            height: p.height,
            hash: crate::core::wire::index::digest_from_proto(crate::core::wire::required(
                p.anchor.as_ref(),
                "anchor head identity",
            )?)?,
        };
        if head.encode_wire()? != bytes {
            return Err(Error::Corrupted("Noncanonical anchor head".into()));
        }
        Ok(head)
    }
}

/// Read the authenticated head pointer without loading its archived proof.
pub(in crate::core) fn head_header(tx: &impl TxRead) -> Result<Option<Head>> {
    tx.get_sealed_bounded::<Head>(super::metadata_store::Table::AnchorHead, b"head", 1024)
}

/// Read and authenticate the referenced row; admission authority remains independently verified.
#[allow(dead_code)]
pub(in crate::core) fn head(tx: &impl super::metadata_store::TxRead) -> Result<Option<ArchiveRow>> {
    use super::metadata_store::Table;
    let Some(head) = head_header(tx)? else {
        return Ok(None);
    };
    let row = tx
        .get_sealed_bounded::<ArchiveRow>(
            Table::Anchors,
            &head.height.to_be_bytes(),
            64 * 1024 * 1024 + 256,
        )?
        .ok_or_else(|| Error::Corrupted("Anchor head archive is missing".into()))?;
    if row.proof.candidate.height != head.height
        || row.proof.candidate.hash()? != head.hash
        || row.proof.candidate.vault_id != tx.identity()?.vault_id
    {
        return Err(Error::Corrupted(
            "Anchor head differs from its archive".into(),
        ));
    }
    Ok(Some(row))
}

/// The later format the admitted chain approved, with the anchor that approved it.
///
/// An anchor with `upgrade_to_format >= 2` is terminal for Format 1, so only the
/// head can carry one. The publication check, the reclamation guardrail and the
/// sealing manifest all read the decision here, from the chain itself, whichever
/// way the anchor was admitted (`FORMAT.md §6.5, §10`). Nothing stores a copy
/// that a separate write would have to record at the right moment.
pub(in crate::core) fn approved_upgrade(tx: &impl TxRead) -> Result<Option<(u32, [u8; 32])>> {
    let Some(row) = head(tx)? else {
        return Ok(None);
    };
    let format = row.proof.candidate.upgrade_to_format;
    if format < 2 {
        return Ok(None);
    }
    Ok(Some((format, row.proof.candidate.hash()?)))
}

/// Read one sealed chain row; callers must also validate its chain linkage.
#[allow(dead_code)]
pub(in crate::core) fn at_height(tx: &impl TxRead, height: u64) -> Result<Option<ArchiveRow>> {
    if height == 0 {
        return Ok(None);
    }
    let row = tx.get_sealed_bounded::<ArchiveRow>(
        super::metadata_store::Table::Anchors,
        &height.to_be_bytes(),
        64 * 1024 * 1024 + 256,
    )?;
    if let Some(row) = &row {
        if row.proof.candidate.height != height
            || row.proof.candidate.vault_id != tx.identity()?.vault_id
        {
            return Err(Error::Corrupted("Anchor archive identity differs".into()));
        }
    }
    Ok(row)
}

/// The complete cut of an admitted anchor; empty for the genesis base.
pub(in crate::core) fn cut_for_anchor(
    tx: &impl TxRead,
    anchor: [u8; 32],
) -> Result<crate::core::index::BaseCut> {
    if anchor == tx.identity()?.trust_anchor.genesis_hash {
        return Ok(Default::default());
    }
    Ok(candidate_for_identity(tx, anchor)
        .map_err(|_| Error::Corrupted("Anchor predecessor is outside the chain".into()))?
        .cut())
}

/// The cut of a base named by hash, from candidate bytes alone: an admitted
/// anchor, or a held candidate whose predecessors resolve. Admission is a
/// separate rule; this only restores what the bytes fix.
pub(in crate::core) fn known_cut(
    tx: &impl TxRead,
    anchor: [u8; 32],
) -> Result<Option<crate::core::index::BaseCut>> {
    let mut pending = Vec::new();
    let mut hash = anchor;
    let mut cut = loop {
        if hash == tx.identity()?.trust_anchor.genesis_hash {
            break crate::core::index::BaseCut::default();
        }
        if let Ok(candidate) = candidate_for_identity(tx, hash) {
            break candidate.cut();
        }
        let Some(event) = super::anchor_events::any_candidate(tx, hash)? else {
            return Ok(None);
        };
        let crate::core::index::IndexRecord::AnchorCandidate(signed) = event.record else {
            return Err(Error::Corrupted("Held candidate source differs".into()));
        };
        if signed.hash()? != hash || pending.len() >= 64 {
            return Ok(None);
        }
        hash = signed.previous_anchor;
        pending.push(signed);
    };
    while let Some(signed) = pending.pop() {
        cut = crate::core::index::finality::AnchorCandidate::resolve(&signed, &cut)?.cut();
    }
    Ok(Some(cut))
}

/// Decode a portable chain that starts at height 1: each candidate's lists
/// resolve against the cut of the proof before it.
pub(in crate::core) fn decode_portable_chain(
    encoded: &[Vec<u8>],
) -> Result<Vec<crate::core::index::finality::format_anchor::FormatAnchor>> {
    let mut previous = crate::core::index::BaseCut::default();
    let mut proofs = Vec::with_capacity(encoded.len());
    for bytes in encoded {
        let proof =
            crate::core::index::finality::format_anchor::FormatAnchor::from_canonical_bytes(
                bytes, &previous,
            )?;
        previous = proof.candidate.cut();
        proofs.push(proof);
    }
    Ok(proofs)
}

/// Join a signed candidate with the complete cut of its admitted predecessor.
/// A predecessor outside the local chain is not yet known; the caller waits.
pub(in crate::core) fn resolve_candidate(
    tx: &impl TxRead,
    signed: &crate::core::index::finality::SignedCandidate,
) -> Result<crate::core::index::finality::AnchorCandidate> {
    // Restoring a cut reads candidate bytes only; admission is a separate rule.
    let previous = match cut_for_anchor(tx, signed.previous_anchor) {
        Ok(cut) => cut,
        Err(error) => match read_staged_source_cut(tx, signed.previous_anchor)? {
            Some(cut) => cut,
            None => known_cut(tx, signed.previous_anchor)?.ok_or(error)?,
        },
    };
    crate::core::index::finality::AnchorCandidate::resolve(signed, &previous)
}

/// Resolve a predecessor only after authenticating the complete local chain.
pub(in crate::core) fn frontier_for_anchor(
    tx: &impl TxRead,
    anchor: [u8; 32],
) -> Result<Vec<crate::core::index::SegmentRef>> {
    let identity = tx.identity()?;
    let genesis = identity.trust_anchor.genesis_hash;
    let mut found = (anchor == genesis).then(|| {
        vec![crate::core::index::SegmentRef {
            device: identity.trust_anchor.genesis_device,
            seq: 1,
            hash: genesis,
        }]
    });
    if let Some(head) = head(tx)? {
        let mut expected = head.proof.candidate.hash()?;
        let mut height = head.proof.candidate.height;
        while height != 0 {
            let row = at_height(tx, height)?
                .ok_or_else(|| Error::Corrupted("Anchor chain archive is missing".into()))?;
            if row.proof.candidate.hash()? != expected {
                return Err(Error::Corrupted("Anchor chain identity differs".into()));
            }
            if expected == anchor {
                found = Some(row.proof.candidate.frontier.clone());
            }
            expected = row.proof.candidate.previous_anchor;
            height -= 1;
        }
        if expected != genesis {
            return Err(Error::Corrupted(
                "Anchor chain does not reach genesis".into(),
            ));
        }
    }
    found.ok_or_else(|| Error::Corrupted("Anchor predecessor is outside the chain".into()))
}

/// Whether `tip` is authenticated as an exact position in the genesis anchor or
/// in any admitted anchor's frontier in `Table::Anchors`. Used when a pre-base
/// `SegmentHashes` row was omitted by checkpoint pruning (`FORMAT.md §6.4`).
pub(in crate::core) fn has_anchored_tip(
    tx: &impl TxRead,
    tip: crate::core::index::SegmentRef,
) -> Result<bool> {
    let identity = tx.identity()?;
    if tip.device == identity.trust_anchor.genesis_device
        && tip.seq == 1
        && tip.hash == identity.trust_anchor.genesis_hash
    {
        return Ok(true);
    }
    if let Some(head) = head(tx)? {
        let mut expected = head.proof.candidate.hash()?;
        let mut height = head.proof.candidate.height;
        while height != 0 {
            let row = at_height(tx, height)?
                .ok_or_else(|| Error::Corrupted("Anchor chain archive is missing".into()))?;
            if row.proof.candidate.hash()? != expected {
                return Err(Error::Corrupted("Anchor chain identity differs".into()));
            }
            if row
                .proof
                .candidate
                .frontier
                .binary_search_by_key(&tip.device, |p| p.device)
                .ok()
                .is_some_and(|idx| row.proof.candidate.frontier[idx] == tip)
            {
                return Ok(true);
            }
            expected = row.proof.candidate.previous_anchor;
            height -= 1;
        }
    }
    Ok(false)
}

/// Whether admitted cuts cover every one of `positions`. What else a device holds
/// of a covered position depends on how it joined, so only this decides about one
/// (`FORMAT.md §6.1`). A cut that ends at a position must name the same hash.
pub(in crate::core) fn covers_anchored_positions(
    tx: &impl TxRead,
    positions: &[SegmentRef],
) -> Result<bool> {
    let height = head(tx)?.map_or(0, |head| head.proof.candidate.height);
    covered_by(
        (1..=height).rev().map(|height| {
            let row = at_height(tx, height)?
                .ok_or_else(|| Error::Corrupted("Anchor chain archive is missing".into()))?;
            Ok(row.proof.candidate.frontier)
        }),
        positions,
    )
}

/// As `covers_anchored_positions`, over the cuts of a chain, latest first.
fn covered_by(
    cuts: impl Iterator<Item = Result<Vec<SegmentRef>>>,
    positions: &[SegmentRef],
) -> Result<bool> {
    let mut covered = false;
    for cut in cuts {
        let cut = cut?;
        for position in positions {
            let tip = cut
                .binary_search_by_key(&position.device, |tip| tip.device)
                .map(|index| cut[index]);
            match tip {
                Ok(tip) if tip.seq == position.seq && tip.hash != position.hash => {
                    return Err(Error::Corrupted(
                        "Signed parent differs from its authenticated clock".into(),
                    ));
                }
                Ok(tip) if tip.seq >= position.seq => {}
                _ if covered => {}
                _ => return Ok(false),
            }
        }
        covered = true;
    }
    Ok(covered)
}

/// Resolve a specific certified checkpoint even after later anchors advance.
pub(in crate::core) fn candidate_for_identity(
    tx: &impl TxRead,
    target: [u8; 32],
) -> Result<crate::core::index::finality::AnchorCandidate> {
    let header = head_header(tx)?
        .ok_or_else(|| Error::Corrupted("Checkpoint anchor chain is missing".into()))?;
    let mut identity = header.hash;
    for height in (1..=header.height).rev() {
        let row = at_height(tx, height)?
            .ok_or_else(|| Error::Corrupted("Checkpoint anchor archive is missing".into()))?;
        let candidate = row.proof.candidate;
        if candidate.hash()? != identity {
            return Err(Error::Corrupted(
                "Checkpoint anchor chain identity differs".into(),
            ));
        }
        if identity == target {
            return Ok(candidate);
        }
        identity = candidate.previous_anchor;
    }
    Err(Error::Corrupted(
        "Retained checkpoint anchor is outside the admitted chain".into(),
    ))
}

/// A missing ordinary dependency can be covered by the admitted predecessor
/// of the head. The exact base position must still be represented.
pub(in crate::core) fn covers_compacted_position(
    tx: &impl TxRead,
    position: SegmentRef,
) -> Result<bool> {
    let Some(head) = head(tx)? else {
        return Ok(false);
    };
    let frontier = frontier_for_anchor(tx, head.proof.candidate.previous_anchor)?;
    let covered = position.seq != 0
        && frontier
            .binary_search_by_key(&position.device, |tip| tip.device)
            .is_ok_and(|index| position.seq <= frontier[index].seq);
    if covered
        && frontier
            .iter()
            .any(|tip| tip.device == position.device && tip.seq == position.seq && *tip != position)
    {
        return Err(Error::Corrupted(
            "Compacted dependency conflicts with its known position".into(),
        ));
    }
    Ok(covered)
}

/// A checkpoint's signed cut must cover the authenticated cut of its base.
pub(in crate::core) fn require_cut_extends_base(
    tx: &impl TxRead,
    base: [u8; 32],
    cut: &[crate::core::index::SegmentRef],
) -> Result<()> {
    require_frontier_extends(&frontier_for_anchor(tx, base)?, cut)
}

pub(in crate::core) fn require_frontier_extends(
    previous: &[crate::core::index::SegmentRef],
    cut: &[crate::core::index::SegmentRef],
) -> Result<()> {
    for previous in previous {
        let tip = cut
            .iter()
            .find(|tip| tip.device == previous.device)
            .ok_or_else(|| Error::Corrupted("Checkpoint cut omits a base author".into()))?;
        if tip.seq < previous.seq || (tip.seq == previous.seq && tip.hash != previous.hash) {
            return Err(Error::Corrupted(
                "Checkpoint cut disagrees with its base".into(),
            ));
        }
    }
    Ok(())
}

/// Retain the preceding anchor and every ancestor as their original
/// canonical candidates and votes, in ascending height order.
#[allow(dead_code)]
pub(in crate::core) fn portable_chain(
    tx: &impl TxRead,
    previous: [u8; 32],
) -> Result<Vec<Vec<u8>>> {
    let genesis = tx.identity()?.trust_anchor.genesis_hash;
    if previous == genesis {
        return Ok(Vec::new());
    }
    let head =
        head_header(tx)?.ok_or_else(|| Error::Corrupted("Anchor predecessor is missing".into()))?;
    let mut expected = head.hash;
    let mut collecting = false;
    let mut newest_first = Vec::new();
    for height in (1..=head.height).rev() {
        let row = at_height(tx, height)?
            .ok_or_else(|| Error::Corrupted("Anchor chain archive is missing".into()))?;
        if row.proof.candidate.hash()? != expected {
            return Err(Error::Corrupted("Anchor chain identity differs".into()));
        }
        collecting |= expected == previous;
        if collecting {
            newest_first.push(row.proof.canonical_bytes()?);
        }
        expected = row.proof.candidate.previous_anchor;
    }
    if !collecting || expected != genesis {
        return Err(Error::Corrupted(
            "Anchor predecessor is outside the chain".into(),
        ));
    }
    newest_first.reverse();
    Ok(newest_first)
}

/// Store a first anchor and head atomically after the caller has checked its cut,
/// configuration and every finalization effect. This function does not perform
/// those semantic checks and must not be used as an admission shortcut.
#[allow(dead_code)]
pub(in crate::core) fn insert_first_verified(
    tx: &super::metadata_store::WriteTx<'_>,
    row: &ArchiveRow,
    required: &[DeviceId],
    admitted_epoch_ms: u64,
) -> Result<()> {
    if head(tx)?.is_some() {
        return Err(Error::Locked("An anchor head is already present".into()));
    }
    insert_verified(tx, row, required, admitted_epoch_ms)
}

/// Atomically append a semantically verified anchor to the current chain.
#[allow(dead_code)]
pub(in crate::core) fn insert_verified(
    tx: &super::metadata_store::WriteTx<'_>,
    row: &ArchiveRow,
    required: &[DeviceId],
    admitted_epoch_ms: u64,
) -> Result<()> {
    insert_verified_row(tx, row, required, Some(admitted_epoch_ms))
}

fn insert_verified_row(
    tx: &WriteTx<'_>,
    row: &ArchiveRow,
    required: &[DeviceId],
    admitted_epoch_ms: Option<u64>,
) -> Result<()> {
    let identity = tx.identity()?;
    let candidate = &row.proof.candidate;
    if candidate.vault_id != identity.vault_id {
        return Err(Error::Corrupted("Anchor vault differs".into()));
    }
    match head(tx)? {
        None if candidate.height == 1
            && candidate.previous_anchor == identity.trust_anchor.genesis_hash => {}
        Some(previous) => {
            let prior = &previous.proof.candidate;
            if prior.height.checked_add(1) != Some(candidate.height)
                || prior.hash()? != candidate.previous_anchor
                || candidate.finalized_epoch_ms < prior.finalized_epoch_ms
            {
                return Err(Error::Corrupted("Anchor successor context differs".into()));
            }
            for tip in &prior.frontier {
                let next = candidate
                    .frontier
                    .iter()
                    .find(|value| value.device == tip.device)
                    .ok_or_else(|| Error::Corrupted("Anchor successor omits an author".into()))?;
                if next.seq < tip.seq || (next.seq == tip.seq && next.hash != tip.hash) {
                    return Err(Error::Corrupted("Anchor successor cut differs".into()));
                }
            }
        }
        None => return Err(Error::Corrupted("First anchor context differs".into())),
    }
    row.proof.verify(required)?;
    row.encode_wire()?;
    let key = candidate.height.to_be_bytes();
    if tx.get_raw(Table::Anchors, &key)?.is_some() {
        return Err(Error::Locked("Anchor height is already present".into()));
    }
    let head = Head {
        height: candidate.height,
        hash: candidate.hash()?,
    };
    tx.put_sealed(Table::Anchors, &key, row)?;
    tx.put_sealed(Table::AnchorHead, b"head", &head)?;
    if let Some(admitted_epoch_ms) = admitted_epoch_ms {
        let time_key = [ADMITTED_TIME_PREFIX, head.hash.as_slice()].concat();
        if tx.get_raw(Table::Settings, &time_key)?.is_some() {
            return Err(Error::Corrupted(
                "Anchor admission time already exists".into(),
            ));
        }
        tx.put_sealed(Table::Settings, &time_key, &admitted_epoch_ms)?;
        super::anchor_locks::release_admitted(tx, head.hash)?;
        super::anchor_events::mark_conflict_check_pending(tx)?;
    }
    Ok(())
}

/// Read the locally authenticated chain in height order and select covered cuts.
#[allow(dead_code)]
pub(in crate::core) fn boundaries(
    tx: &impl super::metadata_store::TxRead,
    cut: Option<&[crate::core::index::SegmentRef]>,
) -> Result<Vec<Vec<crate::core::index::SegmentRef>>> {
    use super::metadata_store::Table;
    let Some(latest) = head(tx)? else {
        return Ok(Vec::new());
    };
    let vault = tx.identity()?;
    let mut expected = latest.proof.candidate.hash()?;
    let mut height = latest.proof.candidate.height;
    let mut result = Vec::new();
    while height != 0 {
        let row = tx
            .get_sealed_bounded::<ArchiveRow>(
                Table::Anchors,
                &height.to_be_bytes(),
                64 * 1024 * 1024 + 256,
            )?
            .ok_or_else(|| Error::Corrupted("Anchor chain archive is missing".into()))?;
        let candidate = &row.proof.candidate;
        if candidate.height != height
            || candidate.vault_id != vault.vault_id
            || candidate.hash()? != expected
        {
            return Err(Error::Corrupted("Anchor chain identity differs".into()));
        }
        if cut.is_none_or(|cut| {
            candidate.frontier.iter().all(|tip| {
                cut.iter().any(|item| {
                    item.device == tip.device
                        && (item.seq > tip.seq || (item.seq == tip.seq && item.hash == tip.hash))
                })
            })
        }) {
            result.push(candidate.frontier.clone());
        }
        expected = candidate.previous_anchor;
        height -= 1;
    }
    if expected != vault.trust_anchor.genesis_hash {
        return Err(Error::Corrupted(
            "Anchor chain does not reach genesis".into(),
        ));
    }
    result.reverse();
    Ok(result)
}
const COMPACTED_VERSION: &[u8] = b"anchor-compacted-version/v1/";
pub(super) const COMPACTED_PACK: &[u8] = b"anchor-compacted-pack/v1/";
const COMPACTED_PACK_SLOT: &[u8] = b"anchor-compacted-pack-slot/v1/";
const HEAD_VERSION: &[u8] = b"anchor-head-version/v1/";

#[derive(Default)]
pub(in crate::core) struct VerifiedCompaction {
    pub selections: Vec<(
        crate::core::index::RetirementId,
        Vec<crate::core::index::VersionId>,
    )>,
    pub compacted: std::collections::BTreeMap<
        crate::core::index::VersionId,
        crate::core::index::finality::retained_state::CompactedVersion,
    >,
    pub compacted_packs: std::collections::BTreeSet<crate::core::index::PackId>,
    /// All un-superseded conflict heads per active file (`head_bitmap_pages`).
    pub heads: Vec<(crate::core::index::FileId, crate::core::index::VersionId)>,
    /// Manifest pages the surviving unretired versions reach.
    pub pages: Vec<crate::core::index::manifest::ManifestPage>,
    /// Pack objects marked released by `released_bitmap_pages` or `compacted_packs_pages`.
    pub released_packs: Vec<crate::core::index::ObjectName>,
}

impl VerifiedCompaction {
    pub(in crate::core) fn install(&self, tx: &WriteTx<'_>, anchor: [u8; 32]) -> Result<()> {
        // Segments the anchor covers may be deleted from the store; a page
        // only they carried must travel with the next version that names it.
        let kept = self
            .pages
            .iter()
            .map(|page| page.digest())
            .collect::<Result<std::collections::HashSet<_>>>()?;
        super::manifest_pages::mark_compacted_except(tx, &kept)?;
        for page in &self.pages {
            super::manifest_pages::put_anchor_page(tx, &anchor, page)?;
        }
        super::manifest_pages::finish_anchor_pages(tx, &anchor)?;
        for entry in self.compacted.values() {
            record_compacted_version_entry(tx, anchor, *entry)?;
        }
        for pack in &self.compacted_packs {
            record_compacted_pack(tx, anchor, *pack)?;
        }
        for &(file, version) in &self.heads {
            record_head_version(tx, anchor, file, version)?;
        }
        let mut all_released = self.released_packs.clone();
        for pack in &self.compacted_packs {
            let name = crate::core::index::ObjectName::pack_slot(*pack);
            if !all_released.contains(&name) {
                all_released.push(name);
            }
        }
        if !all_released.is_empty() {
            super::anchor_locks::put_fences(tx, anchor, &all_released)?;
        }
        Ok(())
    }
}

/// Index one authenticated 49-byte compaction witness in the anchor admission transaction.
pub(in crate::core) fn record_compacted_version_entry(
    tx: &WriteTx<'_>,
    anchor: [u8; 32],
    entry: crate::core::index::finality::retained_state::CompactedVersion,
) -> Result<()> {
    let key = [COMPACTED_VERSION, &anchor, &entry.id.0].concat();
    tx.put_sealed(Table::Settings, &key, &entry.encode_value().to_vec())?;
    crate::core::work_metrics::record(crate::core::work_metrics::Counter::AnchorCompacted, 1);
    Ok(())
}

/// Read one authenticated compacted version's `(VersionId, FileId, CompactedEntryClass)` metadata.
pub(in crate::core) fn compacted_version_entry(
    tx: &impl TxRead,
    anchor: [u8; 32],
    id: crate::core::index::VersionId,
) -> Result<Option<crate::core::index::finality::retained_state::CompactedVersion>> {
    let key = [COMPACTED_VERSION, &anchor, &id.0].concat();
    tx.get_sealed::<Vec<u8>>(Table::Settings, &key)?
        .map(|raw| {
            crate::core::index::finality::retained_state::CompactedVersion::decode_value(id, &raw)
        })
        .transpose()
}

/// Index one authenticated compacted pack (`compacted_packs_pages`) in the anchor admission transaction.
pub(in crate::core) fn record_compacted_pack(
    tx: &WriteTx<'_>,
    anchor: [u8; 32],
    pack: crate::core::index::PackId,
) -> Result<()> {
    let raw = pack.to_bytes();
    let key = [COMPACTED_PACK, &anchor, &raw].concat();
    tx.put_sealed(Table::Settings, &key, &())?;
    let slot_key = [
        COMPACTED_PACK_SLOT,
        &anchor,
        &pack.owner().0,
        &pack.slot().to_be_bytes(),
    ]
    .concat();
    tx.put_sealed(Table::Settings, &slot_key, &raw.to_vec())?;
    Ok(())
}

/// Check whether `pack` is in `compacted_packs_pages` of `anchor`.
pub(in crate::core) fn compacted_pack(
    tx: &impl TxRead,
    anchor: [u8; 32],
    pack: crate::core::index::PackId,
) -> Result<bool> {
    let raw = pack.to_bytes();
    let key = [COMPACTED_PACK, &anchor, &raw].concat();
    Ok(tx.get_sealed::<()>(Table::Settings, &key)?.is_some())
}

/// Check whether `(owner, slot)` is occupied in `compacted_packs_pages` of the current head anchor.
pub(in crate::core) fn head_compacted_pack_slot(
    tx: &impl TxRead,
    owner: DeviceId,
    slot: u64,
) -> Result<Option<crate::core::index::PackId>> {
    let Some(head) = head_header(tx)? else {
        return Ok(None);
    };
    compacted_pack_slot_at(tx, head.hash, owner, slot)
}

/// Check whether `(owner, slot)` is occupied in `compacted_packs_pages` of `anchor`.
pub(in crate::core) fn compacted_pack_slot_at(
    tx: &impl TxRead,
    anchor: [u8; 32],
    owner: DeviceId,
    slot: u64,
) -> Result<Option<crate::core::index::PackId>> {
    let slot_key = [COMPACTED_PACK_SLOT, &anchor, &owner.0, &slot.to_be_bytes()].concat();
    tx.get_sealed::<Vec<u8>>(Table::Settings, &slot_key)?
        .map(|raw| crate::core::index::PackId::from_bytes(&raw))
        .transpose()
}

/// Stream the predecessor's cumulative compacted pack identities.
pub(in crate::core) fn visit_compacted_packs(
    tx: &impl TxRead,
    anchor: [u8; 32],
    mut visit: impl FnMut(crate::core::index::PackId) -> Result<()>,
) -> Result<()> {
    let prefix = [COMPACTED_PACK, &anchor].concat();
    let end = crate::core::helpers::prefix_end(&prefix);
    tx.visit_sealed::<()>(Table::Settings, &prefix, Some(&end), |key, _| {
        let raw = key
            .strip_prefix(prefix.as_slice())
            .ok_or_else(|| Error::Corrupted("Compacted pack is outside its anchor index".into()))?;
        visit(crate::core::index::PackId::from_bytes(raw)?)
    })
}

/// Index one authenticated conflict head version (`head_bitmap_pages`) in the anchor admission transaction.
pub(in crate::core) fn record_head_version(
    tx: &WriteTx<'_>,
    anchor: [u8; 32],
    file: crate::core::index::FileId,
    version: crate::core::index::VersionId,
) -> Result<()> {
    let key = [HEAD_VERSION, &anchor, &file.0, &version.0].concat();
    tx.put_sealed(Table::Settings, &key, &())?;
    Ok(())
}

/// Visit all un-superseded conflict head versions recorded at `anchor`.
pub(in crate::core) fn visit_head_versions(
    tx: &impl TxRead,
    anchor: [u8; 32],
    mut visit: impl FnMut(crate::core::index::FileId, crate::core::index::VersionId) -> Result<()>,
) -> Result<()> {
    let prefix = [HEAD_VERSION, &anchor].concat();
    let end = crate::core::helpers::prefix_end(&prefix);
    tx.visit_sealed::<()>(Table::Settings, &prefix, Some(&end), |key, _| {
        let rest = key
            .strip_prefix(prefix.as_slice())
            .filter(|rest| rest.len() == 48)
            .ok_or_else(|| Error::Corrupted("Head version is outside its anchor index".into()))?;
        visit(
            crate::core::index::FileId(crate::core::helpers::try_bytes_into(&rest[..16])?),
            crate::core::index::VersionId(crate::core::helpers::try_bytes_into(&rest[16..])?),
        )
    })
}

/// Read all un-superseded conflict head versions for `file` recorded at `anchor`.
pub(in crate::core) fn head_versions_at(
    tx: &impl TxRead,
    anchor: [u8; 32],
    file: crate::core::index::FileId,
) -> Result<Vec<crate::core::index::VersionId>> {
    let prefix = [HEAD_VERSION, &anchor, &file.0].concat();
    let end = crate::core::helpers::prefix_end(&prefix);
    let mut result = Vec::new();
    tx.visit_sealed::<()>(Table::Settings, &prefix, Some(&end), |key, _| {
        let rest = key
            .strip_prefix(prefix.as_slice())
            .ok_or_else(|| Error::Corrupted("Head version is outside its file index".into()))?;
        result.push(crate::core::index::VersionId(
            crate::core::helpers::try_bytes_into(rest)?,
        ));
        Ok(())
    })?;
    Ok(result)
}

#[allow(dead_code)]
pub(in crate::core) fn compacted_version(
    tx: &impl TxRead,
    anchor: [u8; 32],
    id: crate::core::index::VersionId,
) -> Result<bool> {
    Ok(compacted_version_entry(tx, anchor, id)?.is_some())
}

/// Read one bounded page of the admitted compaction witness.
pub(in crate::core) fn compacted_versions_page(
    tx: &impl TxRead,
    anchor: [u8; 32],
    after: Option<crate::core::index::VersionId>,
    limit: usize,
) -> Result<Vec<crate::core::index::VersionId>> {
    let prefix = [COMPACTED_VERSION, &anchor].concat();
    let end = crate::core::helpers::prefix_end(&prefix);
    let mut start = prefix.clone();
    if let Some(after) = after {
        start.extend_from_slice(&after.0);
        start.push(0);
    }
    tx.range_raw(Table::Settings, &start, Some(&end), limit)?
        .into_iter()
        .map(|(key, _)| {
            let id = crate::core::index::VersionId(crate::core::helpers::try_bytes_into(
                &key[prefix.len()..],
            )?);
            if !compacted_version(tx, anchor, id)? {
                return Err(Error::Corrupted("Compaction witness is missing".into()));
            }
            Ok(id)
        })
        .collect()
}

/// Stream the predecessor's cumulative compacted version entries `(id, file, class)`.
pub(in crate::core) fn visit_compacted_version_entries(
    tx: &impl TxRead,
    anchor: [u8; 32],
    mut visit: impl FnMut(crate::core::index::finality::retained_state::CompactedVersion) -> Result<()>,
) -> Result<()> {
    let prefix = [COMPACTED_VERSION, &anchor].concat();
    let end = crate::core::helpers::prefix_end(&prefix);
    tx.visit_sealed::<Vec<u8>>(Table::Settings, &prefix, Some(&end), |key, raw| {
        let id = key.strip_prefix(prefix.as_slice()).ok_or_else(|| {
            Error::Corrupted("Compacted version is outside its anchor index".into())
        })?;
        let id = crate::core::index::VersionId(crate::core::helpers::try_bytes_into(id)?);
        let entry =
            crate::core::index::finality::retained_state::CompactedVersion::decode_value(id, &raw)?;
        visit(entry)
    })
}

/// Stream the predecessor's cumulative compacted identities.
pub(in crate::core) fn visit_compacted_versions(
    tx: &impl TxRead,
    anchor: [u8; 32],
    mut visit: impl FnMut(crate::core::index::VersionId) -> Result<()>,
) -> Result<()> {
    visit_compacted_version_entries(tx, anchor, |entry| visit(entry.id))
}
