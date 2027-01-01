//! Independently close complete retained source sets and approved author roots.
use super::*;
use crate::core::index::checkpoint_inputs::AuthorCommitment;
use crate::core::index::{
    checkpoint::ContributionKind,
    checkpoint_manifest::{AuthorRoot, Manifest},
};
use crate::core::storage::{checkpoint_contributions as pool, checkpoint_sources};

struct Scan<'a, T: TxRead> {
    inner: &'a VaultInner,
    tx: &'a T,
    cut: CheckpointSourceCut,
    archive: Option<Manifest>,
    base: Vec<SegmentRef>,
    filter: PreBaseFilter,
    current: Option<(CheckpointSource, u64, bool)>,
    aggregate: Option<AuthorCommitment>,
    previous: Option<SegmentRef>,
    claimed: Option<(SegmentRef, AuthorRoot)>,
    verified_authors: std::collections::BTreeSet<DeviceId>,
    descriptors: pool::DescriptorCache,
}
impl<T: TxRead> Scan<'_, T> {
    fn finish_source(&mut self) -> Result<()> {
        let Some((source, mut actual_count, saw_descriptor)) = self.current.take() else {
            return Ok(());
        };
        let mut count = 0u64;
        let compacted = source.reference().seq
            <= compacted_descriptor_count(&self.base, source.reference().device);
        // Below the base a source is visited only through a record row (unless its
        // descriptor carries an uncompleted reclamation proof_source), and its
        // descriptor then joins the author root as it does in a checkpoint.
        if compacted && !saw_descriptor {
            let key = crate::core::storage::metadata_store::segment_key(
                &source.reference().device,
                source.reference().seq,
            );
            let descriptor =
                self.descriptors
                    .get(self.tx, ContributionKind::SegmentDescriptors, &key)?;
            self.aggregate
                .as_mut()
                .ok_or_else(|| invalid("Retained aggregate is missing"))?
                .insert(
                    ContributionKind::SegmentDescriptors,
                    &descriptor.contribution,
                )?;
            actual_count = actual_count
                .checked_add(1)
                .ok_or_else(|| invalid("Retained source count overflow"))?;
        }
        // Exact expected inclusion plus exact cardinality proves set equality,
        // applying the same `FORMAT.md §6.4` pre-base survival filter as publication.
        let mut originals = pool::DescriptorCache::default();
        let source_ref = source.reference();
        for item in source.contributions() {
            let mut item = item?;
            if item.kind == ContributionKind::SegmentDescriptors {
                if compacted && !self.filter.retain_descriptor(self.tx, &source)? {
                    continue;
                }
                if compacted {
                    item.contribution = self.filter.project_descriptor(
                        self.tx,
                        source_ref.device,
                        source_ref.seq,
                        item.contribution,
                    )?;
                }
            } else if !self.filter.retain_record(
                self.tx,
                source_ref.device,
                source_ref.seq,
                item.kind,
                &item.contribution,
            )? {
                continue;
            }
            if originals.get(self.tx, item.kind, item.contribution.key())? != item {
                return Err(invalid(
                    "Complete retained projection is missing or differs",
                ));
            }
            count = count
                .checked_add(1)
                .ok_or_else(|| invalid("Retained source count overflow"))?;
        }
        if count != actual_count {
            return Err(invalid("Complete retained source cardinality differs"));
        }
        let reference = source.reference();
        let (tip, root) = if let Some(manifest) = &self.archive {
            let index = manifest
                .frontier
                .binary_search_by_key(&reference.device, |tip| tip.device)
                .map_err(|_| invalid("Retained author is absent from the published archive"))?;
            (
                manifest.frontier[index],
                manifest.author_roots[index].clone(),
            )
        } else {
            super::super::importer::source_author_claim(self.inner, self.tx, reference)?
        };
        if reference.seq == tip.seq
            && (reference != tip
                || self
                    .aggregate
                    .as_ref()
                    .ok_or_else(|| invalid("Retained author aggregate missing"))?
                    .author_root()?
                    != root)
        {
            return Err(invalid(
                "Complete retained author differs from approved root",
            ));
        }
        if reference == tip {
            self.verified_authors.insert(tip.device);
        }
        self.previous = Some(reference);
        self.claimed = Some((tip, root));
        Ok(())
    }
    fn finish_author(&mut self) -> Result<()> {
        let Some((tip, root)) = &self.claimed else {
            return Ok(());
        };
        if self.previous == Some(*tip) {
            return Ok(());
        }
        let aggregate = self
            .aggregate
            .as_ref()
            .ok_or_else(|| invalid("Retained author aggregate missing"))?;
        if !self.is_base_tip(tip) || aggregate.author_root()? != *root {
            return Err(invalid("Retained author stops before its approved cut"));
        }
        self.verified_authors.insert(tip.device);
        Ok(())
    }
    /// Only a tip that is also the base tip may have no row: the checkpoint omits
    /// a descriptor inside the base cut once nothing refers to it.
    fn is_base_tip(&self, tip: &SegmentRef) -> bool {
        self.base
            .binary_search_by_key(&tip.device, |base| base.device)
            .is_ok_and(|index| self.base[index] == *tip)
    }
    /// An author without any row has an empty root.
    fn is_empty_author(&self, tip: &SegmentRef, root: &AuthorRoot) -> Result<bool> {
        let empty = AuthorCommitment::empty_in_domain(
            self.inner.vault_id,
            self.cut.base_anchor,
            self.inner.trust_anchor.genesis_hash,
            tip.device,
        )?;
        Ok(self.is_base_tip(tip) && empty.author_root()? == *root)
    }
    fn row(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        let item = self.descriptors.open(self.tx, key, value)?;
        let device = DeviceId(crate::core::helpers::try_bytes_into(&key[..32])?);
        let seq = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key[32..40])?);
        let compacted = compacted_descriptor_count(&self.base, device);
        // The permanent pool also holds rows that only an earlier checkpoint kept.
        if seq <= compacted {
            let kept = if item.kind == ContributionKind::SegmentDescriptors {
                self.filter
                    .retain_descriptor_value(self.tx, item.contribution.value())?
            } else {
                self.filter
                    .retain_record(self.tx, device, seq, item.kind, &item.contribution)?
            };
            if !kept {
                return Ok(());
            }
        }
        let reference = SegmentRef {
            device,
            seq,
            hash: self
                .tx
                .segment_hash(&device, seq)?
                .ok_or_else(|| invalid("Retained source permanent hash is missing"))?,
        };
        if self
            .current
            .as_ref()
            .is_none_or(|(source, _, _)| source.reference() != reference)
        {
            self.finish_source()?;
            if self.previous.is_none_or(|old| old.device != device) {
                self.finish_author()?;
                if seq > compacted + 1 {
                    return Err(invalid("Retained author prefix exceeds its verified base"));
                }
                self.aggregate = Some(AuthorCommitment::empty_in_domain(
                    self.inner.vault_id,
                    self.cut.base_anchor,
                    self.inner.trust_anchor.genesis_hash,
                    device,
                )?);
            } else if self
                .previous
                .is_none_or(|old| old.seq.checked_add(1) != Some(seq) && seq > compacted + 1)
            {
                return Err(invalid("Complete retained author has a source hole"));
            }
            let previous = if seq == 1 {
                None
            } else if let Some(hash) = self.tx.segment_hash(&device, seq - 1)? {
                Some(hash)
            } else if seq <= compacted + 1 {
                self.tx
                    .segment_meta(&device, seq)?
                    .and_then(|meta| meta.prev)
            } else {
                return Err(invalid(
                    "Retained source predecessor is missing above its verified base",
                ));
            };
            self.current = Some((
                original_at(self.inner, self.tx, &self.cut, reference, previous)?,
                0,
                false,
            ));
        }
        let aggregate = self
            .aggregate
            .as_mut()
            .ok_or_else(|| invalid("Retained aggregate is missing"))?;
        aggregate.insert(item.kind, &item.contribution)?;
        let (_, count, saw_descriptor) = self
            .current
            .as_mut()
            .ok_or_else(|| invalid("Retained source is missing"))?;
        if item.kind == ContributionKind::SegmentDescriptors {
            *saw_descriptor = true;
        }
        *count = count
            .checked_add(1)
            .ok_or_else(|| invalid("Retained source count overflow"))?;
        Ok(())
    }
}

pub(in crate::core::vault::checkpoint_publication) fn check_complete_pool(
    inner: &VaultInner,
    tx: &impl TxRead,
) -> Result<()> {
    let archive = super::super::importer::latest_published_manifest(inner, tx)?;
    let cut = CheckpointSourceCut {
        base_anchor: archive
            .as_ref()
            .map_or(inner.trust_anchor.genesis_hash, |manifest| {
                manifest.base_anchor
            }),
        frontier: tx
            .all_frontiers()?
            .into_iter()
            .map(|(device, f)| SegmentRef {
                device,
                seq: f.seq,
                hash: f.hash,
            })
            .collect(),
    };
    let base = base_pruning_frontier(tx, cut.base_anchor)?;
    checkpoint_sources::check_complete_inputs(tx, |name, input| {
        let manifest = super::super::importer::retained_source_manifest(inner, name)?;
        let base = base_pruning_frontier(tx, manifest.base_anchor)?;
        let (device, seq) = crate::core::storage::metadata_store::decode_segment_key(input.key())?;
        if seq == 0 || seq > compacted_descriptor_count(&base, device) {
            return Err(invalid("Retained source fact has no complete contribution"));
        }
        let hash = tx
            .segment_hash(&device, seq)?
            .ok_or_else(|| invalid("Compacted source fact has no permanent identity"))?;
        let previous = if seq == 1 {
            None
        } else {
            Some(
                tx.segment_hash(&device, seq - 1)?
                    .ok_or_else(|| invalid("Compacted source fact has no permanent predecessor"))?,
            )
        };
        let source = original_at(inner, tx, &cut, SegmentRef { device, seq, hash }, previous)?;
        if !source.has_descriptor() {
            // Neither the original nor a pool row is left: the fact itself must
            // still match the native metadata and clock of its source.
            return if checkpoint_sources::input(tx, source.reference())? == *input {
                Ok(())
            } else {
                Err(invalid("Compacted source fact differs from its source"))
            };
        }
        if source
            .contribution_at(ContributionKind::SegmentDescriptors, input.key())?
            .contribution
            != *input
        {
            return Err(invalid(
                "Compacted source fact differs from its signed original",
            ));
        }
        Ok(())
    })?;
    // The pool holds what the published checkpoint kept, so a record that replaces
    // one of them past that checkpoint's cut does not count here.
    let kept = archive.as_ref().map_or(&cut.frontier, |m| &m.frontier);
    let filter = PreBaseFilter::from_frontier(tx, cut.base_anchor, kept)?;
    let mut scan = Scan {
        inner,
        tx,
        cut,
        archive,
        base,
        filter,
        current: None,
        aggregate: None,
        previous: None,
        claimed: None,
        verified_authors: Default::default(),
        descriptors: pool::DescriptorCache::default(),
    };
    tx.visit_raw(Table::CheckpointContributions, &[], None, |key, value| {
        scan.row(key, value)
    })?;
    scan.finish_source()?;
    scan.finish_author()?;
    if let Some(manifest) = &scan.archive {
        for (tip, root) in manifest.frontier.iter().zip(&manifest.author_roots) {
            if !scan.verified_authors.contains(&tip.device) && !scan.is_empty_author(tip, root)? {
                return Err(invalid("Published archive author coverage is incomplete"));
            }
        }
    }
    Ok(())
}
