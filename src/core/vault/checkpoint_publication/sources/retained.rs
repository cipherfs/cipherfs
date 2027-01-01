//! Typed projections from the complete approved native pool, without a packet.
use super::*;
use crate::core::index::checkpoint::{Contribution, ContributionKind};
use crate::core::index::checkpoint_inputs::{
    CheckpointSourceDescriptor, ClassifiedContribution, OriginalContributions,
};
use crate::core::storage::{checkpoint_contributions as pool, metadata_store::WeakReader};

pub(super) struct RetainedSource {
    pub(super) descriptor: Option<(CheckpointSourceDescriptor, Contribution)>,
    pub(super) reference: SegmentRef,
    pub(super) reader: WeakReader,
}
impl CheckpointSource {
    /// Test the time bound on an independently approved source. A manifest
    /// page is committed by digest and has no retained ordinal projection.
    /// Its authenticated sealing time bounds its commit, but a later seal
    /// alone never proves a late commit.
    pub(in crate::core::vault::checkpoint_publication) fn commits_through(
        &self,
        through: u64,
    ) -> Result<bool> {
        Ok(self.commit_after(through)?.is_none())
    }

    pub(in crate::core::vault::checkpoint_publication) fn commit_after(
        &self,
        through: u64,
    ) -> Result<Option<u64>> {
        if let Some(segment) = self.segment() {
            for ordinal in 0..segment.records.len() {
                if segment.record_commit(ordinal)?.commit_time_ms > through {
                    return Ok(Some(segment.record_commit(ordinal)?.commit_time_ms));
                }
            }
            return Ok(None);
        }
        let retained = self
            .retained
            .as_ref()
            .ok_or_else(|| invalid("Retained source is missing"))?;
        let (descriptor, _) = retained
            .descriptor
            .as_ref()
            .ok_or_else(|| invalid("Unanchored source has no descriptor"))?;
        let mut ordinal = 0;
        while ordinal < descriptor.record_count() {
            let next = retained.next_original(ordinal)?;
            let position = next
                .as_ref()
                .map_or(descriptor.record_count(), |(_, position)| *position);
            if position != ordinal && descriptor.sealing_time_epoch_ms() > through {
                return Err(Error::not_found(
                    "Finality needs the original segment to bound a page commit",
                ));
            }
            let Some((input, _)) = next else {
                break;
            };
            if input.contribution.commit_time_ms() > through {
                return Ok(Some(input.contribution.commit_time_ms()));
            }
            ordinal = position + 1;
        }
        Ok(None)
    }
}

impl RetainedSource {
    /// Load either the requested dense ordinal or the next preserved sparse ordinal.
    fn next_original(&self, ordinal: u32) -> Result<Option<(ClassifiedContribution, u32)>> {
        self.reader.with_read_tx(|tx| {
            let (input, original) = if let Some((descriptor, _)) = &self.descriptor {
                // Page records hold no original: the author root commits
                // exactly which ordinals do, so move to the next one held.
                let position = segment_key(&self.reference.device, self.reference.seq);
                let mut ordinal = ordinal;
                while ordinal < descriptor.record_count()
                    && pool::original_at(tx, &position, ordinal)?.is_none()
                {
                    ordinal += 1;
                }
                if ordinal >= descriptor.record_count() {
                    return Ok(None);
                }
                let (input, compacted) =
                    pool::original_with_compaction(tx, self.reference, ordinal)?;
                if compacted {
                    return Ok(Some((input, ordinal)));
                }
                let original = descriptor.record_with_file(
                    input.kind,
                    &input.contribution,
                    tx.crypto().version_file(),
                    &crate::core::storage::manifest_pages::TxPages(tx),
                )?;
                if original.ordinal() != ordinal {
                    return Err(invalid("Retained original ordinal differs"));
                }
                (input, original)
            } else {
                use crate::core::storage::{checkpoint_merge, source_clocks};
                let retained = checkpoint_merge::next_source_original(tx, self.reference, ordinal)?;
                if let Some(item) = pool::next_compacted_manifest_original(
                    tx,
                    self.reference,
                    ordinal,
                    retained.as_ref().map(|item| item.ordinal),
                )? {
                    return Ok(Some(item));
                }
                let Some(retained) = retained else {
                    return Ok(None);
                };
                source_clocks::anchored_source(tx, self.reference)?
                    .ok_or_else(|| invalid("Retained original has no verified base"))?;
                let input = pool::original(tx, self.reference, retained.ordinal)?;
                let record_input = input.contribution.record_input()?;
                if record_input.body != retained.record_body.body()
                    || record_input.committed_epoch_ms != retained.time_ms
                {
                    return Err(invalid(
                        "Checkpoint projection differs from preserved original",
                    ));
                }
                let _ = crate::core::wire::records::decode_record_with_file(
                    &retained.record_body,
                    self.reference.device,
                    tx.crypto().version_file(),
                    &crate::core::storage::manifest_pages::TxPages(tx),
                )?;
                return Ok(Some((input, retained.ordinal)));
            };
            if original.source() != self.reference {
                return Err(invalid("Retained original source differs"));
            }
            Ok(Some((input, original.ordinal())))
        })
    }

    pub(super) fn original(&self, ordinal: u32) -> Result<ClassifiedContribution> {
        self.next_original(ordinal)?
            .filter(|(_, position)| *position == ordinal)
            .map(|(input, _)| input)
            .ok_or_else(|| invalid("Retained original ordinal is absent"))
    }
    pub(super) fn point(
        &self,
        kind: ContributionKind,
        key: &[u8],
    ) -> Result<ClassifiedContribution> {
        let source = self.reference;
        if key.get(..40) != Some(segment_key(&source.device, source.seq).as_slice()) {
            return Err(invalid("Retained projection belongs to another source"));
        }
        if kind == ContributionKind::SegmentDescriptors {
            let item = pool::read(&self.reader, kind, key)?;
            if self
                .descriptor
                .as_ref()
                .is_none_or(|(_, input)| item.contribution != *input)
            {
                return Err(invalid("Retained source contribution changed"));
            }
            return Ok(item);
        }
        let ordinal = u32::from_be_bytes(crate::core::helpers::try_bytes_into(
            key.get(40..44)
                .ok_or_else(|| invalid("Retained projection has no ordinal"))?,
        )?);
        let input = self.original(ordinal)?;
        if input.kind != kind {
            return Err(invalid(
                "Retained projection differs from complete original",
            ));
        }
        let contribution = input.contribution;
        if contribution.key() != key {
            return Err(Error::not_found("Retained projection key differs"));
        }
        Ok(ClassifiedContribution { kind, contribution })
    }
}

/// Resumable immutable inputs from a signed packet or a complete approved pool.
/// Both carriers use exactly the same original-ordinal/subprojection bookmarks.
pub struct CheckpointContributions<'a> {
    source: &'a CheckpointSource,
    signed: Option<OriginalContributions<'a>>,
    cursor: pb::LocalCheckpointProjectionCursor,
    failed: bool,
}
impl<'a> CheckpointContributions<'a> {
    pub(super) fn new(source: &'a CheckpointSource) -> Self {
        Self {
            source,
            signed: source.decoded.as_ref().map(|segment| {
                OriginalContributions::new(
                    segment,
                    source.reference.hash,
                    source.bytes.len() as u64,
                )
                .with_original_source(&source.bytes)
            }),
            cursor: pb::LocalCheckpointProjectionCursor {
                source: segment_ref_to_proto(&source.reference).encode_to_vec(),
                emitted_source: source
                    .retained
                    .as_ref()
                    .is_some_and(|r| r.descriptor.is_none()),
                ..Default::default()
            },
            failed: false,
        }
    }
    pub(super) fn resume(source: &'a CheckpointSource, bytes: &[u8]) -> Result<Self> {
        let mut value = Self::new(source);
        if let Some(segment) = &source.decoded {
            value.signed = Some(
                OriginalContributions::resume(
                    segment,
                    source.reference.hash,
                    source.bytes.len() as u64,
                    bytes,
                )?
                .with_original_source(&source.bytes),
            );
            return Ok(value);
        }
        if bytes.len() > 256 {
            return Err(invalid("Retained projection bookmark exceeds bound"));
        }
        value.cursor = crate::core::wire::decode_message(bytes)?;
        let p = &value.cursor;
        if p.source != segment_ref_to_proto(&source.reference).encode_to_vec()
            || (value.retained()?.descriptor.is_some() && p.ordinal > source.record_count())
            || (value.retained()?.descriptor.is_none() && !p.emitted_source)
            || p.sub_index != 0
            || (!p.emitted_source && p.ordinal != 0)
            || p.encode_to_vec() != bytes
        {
            return Err(invalid("Retained projection bookmark differs"));
        }
        Ok(value)
    }
    /// A bounded bookmark, carrying no shared approval or completeness authority.
    pub fn save_cursor(&self) -> Result<Vec<u8>> {
        if let Some(signed) = &self.signed {
            return signed.save_cursor();
        }
        if self.failed {
            return Err(invalid("Failed retained projection has no bookmark"));
        }
        Ok(self.cursor.encode_to_vec())
    }
    fn retained(&self) -> Result<&RetainedSource> {
        self.source
            .retained
            .as_ref()
            .ok_or_else(|| invalid("Retained source is missing"))
    }
    fn next_retained(&mut self) -> Result<Option<ClassifiedContribution>> {
        if !self.cursor.emitted_source {
            let key = segment_key(&self.source.reference.device, self.source.reference.seq);
            let item = self
                .retained()?
                .point(ContributionKind::SegmentDescriptors, &key)?;
            self.cursor.emitted_source = true;
            return Ok(Some(item));
        }
        if let Some((item, ordinal)) = self.retained()?.next_original(self.cursor.ordinal)? {
            self.cursor.ordinal = ordinal
                .checked_add(1)
                .ok_or_else(|| invalid("Retained projection ordinal overflow"))?;
            return Ok(Some(item));
        }
        Ok(None)
    }
}
impl Iterator for CheckpointContributions<'_> {
    type Item = Result<ClassifiedContribution>;
    fn next(&mut self) -> Option<Self::Item> {
        if let Some(signed) = &mut self.signed {
            return signed.next();
        }
        if self.failed {
            return None;
        }
        match self.next_retained() {
            Ok(value) => value.map(Ok),
            Err(error) => {
                self.failed = true;
                Some(Err(error))
            }
        }
    }
}
