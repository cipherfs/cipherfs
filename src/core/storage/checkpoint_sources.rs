//! Retained checkpoint source facts. Storage alone grants no activation authority.

use super::metadata_store::{SegmentMeta, Table, TxRead, WriteTx, segment_key};
use crate::core::index::checkpoint::Contribution;
use crate::core::index::checkpoint_inputs::CheckpointSourceDescriptor;
use crate::core::index::{ObjectName, SegmentRef};
use crate::core::wire::{WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;

pub(in crate::core) const PREFIX: &[u8] = b"checkpoint-source-input/v1/";
const MAX_BYTES: usize = crate::core::index::checkpoint::SHARD_MAX_BYTES + 4096;

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}
fn key(source: SegmentRef) -> Vec<u8> {
    [PREFIX, segment_key(&source.device, source.seq).as_slice()].concat()
}
fn contribution(bytes: &[u8]) -> Result<Contribution> {
    let p: pb::LocalCheckpointContribution = crate::core::wire::decode_message(bytes)?;
    if p.encode_to_vec() != bytes {
        return Err(invalid(
            "Noncanonical retained checkpoint source contribution",
        ));
    }
    Contribution::new(p.key, p.value, p.committed_epoch_ms)
}
struct Source(pb::LocalCheckpointStagedSource);

fn encode_contribution(input: &Contribution) -> pb::LocalCheckpointContribution {
    pb::LocalCheckpointContribution {
        key: input.key().to_vec(),
        value: input.value().to_vec(),
        committed_epoch_ms: input.commit_time_ms(),
    }
}

impl Source {
    fn resolve(&self, position: &[u8]) -> Result<(Contribution, usize)> {
        let input = contribution(&self.0.contribution)?;
        if input.key() != position {
            return Err(invalid("Retained source input differs from its position"));
        }
        Ok((input, self.0.contribution.len()))
    }
}

fn read_row(tx: &impl TxRead, reference: SegmentRef) -> Result<Option<Source>> {
    let position = segment_key(&reference.device, reference.seq);
    if let Some((mut admission, input)) =
        super::checkpoint_contributions::descriptor_admission(tx, &position)?
    {
        admission.contribution = encode_contribution(&input).encode_to_vec();
        let source = Source(admission);
        source.encode_wire()?;
        return Ok(Some(source));
    }
    tx.get_sealed_bounded::<Source>(Table::Settings, &key(reference), MAX_BYTES + 256)
}

/// Move staging provenance into the descriptor as soon as the pool has the body.
pub(super) fn compact(tx: &WriteTx<'_>, input: &Contribution) -> Result<()> {
    let row_key = [PREFIX, input.key()].concat();
    let Some(row) = tx.get_sealed_bounded::<Source>(Table::Settings, &row_key, MAX_BYTES + 256)?
    else {
        return Ok(());
    };
    if row.resolve(input.key())?.0 != *input
        || !super::checkpoint_contributions::attach_descriptor_admission(tx, input, row.0)?
    {
        return Err(invalid("Retained source descriptor backing differs"));
    }
    tx.remove_raw(Table::Settings, &row_key)
}

impl WireValue for Source {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        if !matches!(
            ObjectName::parse_checked(&self.0.manifest_object_name)?,
            ObjectName::Checkpoint { .. }
        ) || self.0.admission_revision == 0
            || self.0.contribution.len() > crate::core::index::checkpoint::SHARD_MAX_BYTES
        {
            return Err(invalid("Invalid retained checkpoint source provenance"));
        }
        if contribution(&self.0.contribution)?.key().len() != 40 {
            return Err(invalid("Retained checkpoint source key is not a position"));
        }
        let bytes = self.0.encode_to_vec();
        if bytes.len() > MAX_BYTES {
            return Err(invalid("Retained checkpoint source exceeds its bound"));
        }
        Ok(bytes)
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(invalid("Retained checkpoint source exceeds its bound"));
        }
        let value = Self(crate::core::wire::decode_message(bytes)?);
        if value.encode_wire()? != bytes {
            return Err(invalid("Noncanonical retained checkpoint source"));
        }
        Ok(value)
    }
}
fn meta(source: &CheckpointSourceDescriptor) -> SegmentMeta {
    SegmentMeta {
        format: source.format(),
        epoch: source.key_epoch(),
        prev: source.previous_hash(),
        hash: source.reference().hash,
        len: source.source_length_bytes(),
        time_ms: source.sealing_time_epoch_ms(),
        deps: source.dependencies().to_vec(),
        batch: source.batch(),
    }
}

pub(in crate::core) fn fills_anchored_length(
    baseline: &impl TxRead,
    reference: SegmentRef,
    previous: &SegmentMeta,
    expected: &SegmentMeta,
) -> Result<bool> {
    Ok(previous.len == 0
        && expected.len != 0
        && *previous
            == (SegmentMeta {
                len: 0,
                ..expected.clone()
            })
        && super::source_clocks::check_anchored_metadata(baseline, reference, previous)?)
}

/// Called only by the verified, fenced shadow importer, before any shared selection.
/// Known permanent hashes and existing immutable metadata cannot be overwritten.
pub(in crate::core) fn install_verified(
    tx: &WriteTx<'_>,
    manifest: ObjectName,
    admission_revision: u64,
    reconstructed: bool,
    encoded: &[u8],
) -> Result<CheckpointSourceDescriptor> {
    let input = contribution(encoded)?;
    let source = CheckpointSourceDescriptor::decode(
        &input,
        &tx.identity()?.trust_anchor,
        &|epoch| tx.proof_index_key(epoch),
        |hash| super::anchor_archive::cut_for_anchor(tx, hash),
    )?;
    let reference = source.reference();
    let identity = segment_key(&reference.device, reference.seq);
    if tx
        .segment_hash(&reference.device, reference.seq)?
        .is_some_and(|old| old != reference.hash)
    {
        return Err(invalid(
            "Checkpoint source conflicts with a permanent known hash",
        ));
    }
    let expected = meta(&source);
    if let Some(previous) = tx.segment_meta(&reference.device, reference.seq)? {
        if previous != expected {
            // An anchored record authenticates the ordering facts, but omits
            // the original container length. A verified descriptor can fill it in.
            if !fills_anchored_length(tx, reference, &previous, &expected)? {
                return Err(invalid(
                    "Checkpoint source would replace different original facts",
                ));
            }
            tx.put_plain(Table::SegmentMeta, &identity, &expected)?;
        }
    } else {
        tx.put_plain(Table::SegmentMeta, &identity, &expected)?;
    }
    super::entry_sources::retain(tx, reference, source.key_epoch())?;
    super::source_clocks::record_checkpoint_descriptor(tx, &source)?;
    if let Some(previous) = read_row(tx, reference)? {
        if previous.resolve(&identity)?.0 != input {
            return Err(invalid("Retained checkpoint source input changed"));
        }
    }
    let row = Source(pb::LocalCheckpointStagedSource {
        manifest_object_name: manifest.to_string(),
        admission_revision,
        reconstructed,
        contribution: encoded.to_vec(),
    });
    row.encode_wire()?;
    let row_key = key(reference);
    if super::checkpoint_contributions::attach_descriptor_admission(tx, &input, row.0.clone())? {
        tx.remove_raw(Table::Settings, &row_key)?;
    } else {
        tx.put_sealed(Table::Settings, &row_key, &row)?;
    }
    Ok(source)
}

/// Read exact retained facts; this does not prove that their checkpoint is active.
pub(in crate::core) fn read(
    tx: &impl TxRead,
    reference: SegmentRef,
) -> Result<(CheckpointSourceDescriptor, usize)> {
    read_if_retained(tx, reference)?
        .ok_or_else(|| invalid("Retained checkpoint source input is missing"))
}

pub(in crate::core) fn read_if_retained(
    tx: &impl TxRead,
    reference: SegmentRef,
) -> Result<Option<(CheckpointSourceDescriptor, usize)>> {
    let Some(row) = read_row(tx, reference)? else {
        return Ok(None);
    };
    let position = segment_key(&reference.device, reference.seq);
    let (input, length) = row.resolve(&position)?;
    let source = check_native_source(tx, reference, &input)?;
    Ok(Some((source, length)))
}

fn check_native_source(
    tx: &impl TxRead,
    reference: SegmentRef,
    input: &Contribution,
) -> Result<CheckpointSourceDescriptor> {
    let source = CheckpointSourceDescriptor::decode(
        input,
        &tx.identity()?.trust_anchor,
        &|epoch| tx.proof_index_key(epoch),
        |hash| super::anchor_archive::cut_for_anchor(tx, hash),
    )?;
    if source.reference() != reference
        || tx.segment_meta(&reference.device, reference.seq)? != Some(meta(&source))
    {
        return Err(invalid(
            "Retained checkpoint source differs from native original metadata",
        ));
    }
    if super::source_clocks::base_context(tx, reference)? != source.causality().base
        || super::source_clocks::read(tx, reference)? != source.complete_past()
        || super::source_clocks::authority_context(tx, reference)? != *source.complete_authority()
    {
        return Err(invalid(
            "Retained checkpoint source differs from native source context",
        ));
    }
    Ok(source)
}

/// Original admission provenance, checked against the immutable native facts.
pub(in crate::core) fn input(tx: &impl TxRead, reference: SegmentRef) -> Result<Contribution> {
    let row =
        read_row(tx, reference)?.ok_or_else(|| invalid("Retained source input is missing"))?;
    let position = segment_key(&reference.device, reference.seq);
    let (input, _) = row.resolve(&position)?;
    check_native_source(tx, reference, &input)?;
    Ok(input)
}

pub(in crate::core) fn check_complete_inputs(
    tx: &impl TxRead,
    mut verify_compacted: impl FnMut(ObjectName, &Contribution) -> Result<()>,
) -> Result<()> {
    tx.visit_raw(
        Table::Settings,
        PREFIX,
        Some(&crate::core::helpers::prefix_end(PREFIX)),
        |key, _| {
            let row = tx
                .get_sealed_bounded::<Source>(Table::Settings, key, MAX_BYTES + 256)?
                .ok_or_else(|| invalid("Retained source fact is missing"))?;
            let position = &key[PREFIX.len()..];
            let (input, _) = row.resolve(position)?;
            match super::checkpoint_contributions::get(
                tx,
                crate::core::index::checkpoint::ContributionKind::SegmentDescriptors,
                input.key(),
            ) {
                Ok(item) if item.contribution == input => {}
                Ok(_) => {
                    return Err(invalid(
                        "Retained source fact differs from its complete contribution",
                    ));
                }
                Err(Error::NotFound(_)) => verify_compacted(
                    ObjectName::parse_checked(&row.0.manifest_object_name)?,
                    &input,
                )?,
                Err(error) => return Err(error),
            }
            Ok(())
        },
    )
}

/// Original admission provenance, checked against the immutable native facts.
pub(in crate::core) fn provenance(
    tx: &impl TxRead,
    reference: SegmentRef,
) -> Result<Option<(ObjectName, u64)>> {
    let Some(row) = read_row(tx, reference)? else {
        return Ok(None);
    };
    let position = segment_key(&reference.device, reference.seq);
    let (input, _) = row.resolve(&position)?;
    check_native_source(tx, reference, &input)?;
    Ok(Some((
        ObjectName::parse_checked(&row.0.manifest_object_name)?,
        row.0.admission_revision,
    )))
}

/// Verify the full canonical facts and their captured admission provenance.
pub(in crate::core) fn check_admitted(
    tx: &impl TxRead,
    reference: SegmentRef,
    manifest: ObjectName,
    admission_revision: u64,
    reconstructed: bool,
    encoded: &[u8],
) -> Result<()> {
    let row = read_row(tx, reference)?
        .ok_or_else(|| invalid("Retained checkpoint source provenance is missing"))?;
    let position = segment_key(&reference.device, reference.seq);
    let (input, _) = row.resolve(&position)?;
    if row.0.manifest_object_name != manifest.to_string()
        || row.0.admission_revision != admission_revision
        || row.0.reconstructed != reconstructed
        || input != contribution(encoded)?
    {
        return Err(invalid(
            "Retained checkpoint source differs from captured admission",
        ));
    }
    check_native_source(tx, reference, &input)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::index::checkpoint::ContributionKind;
    use crate::core::index::checkpoint_inputs::OriginalContributions;
    use crate::core::storage::checkpoint_contributions::{
        projection_fixture, projection_fixture_length,
    };

    #[test]
    fn checkpoint_descriptor_reference_requires_its_exact_pool_row() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = super::super::MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[7; 32], false)?;
        let segment = projection_fixture()?;
        let length = projection_fixture_length(&segment)?;
        let item = OriginalContributions::new(&segment, [8; 32], length)
            .next()
            .transpose()?
            .ok_or_else(|| invalid("Missing fixture descriptor"))?;
        assert_eq!(item.kind, ContributionKind::SegmentDescriptors);
        let input = &item.contribution;
        let encoded = encode_contribution(input).encode_to_vec();
        let row_key = [PREFIX, input.key()].concat();
        let tx = store.write()?;
        tx.put_identity(&super::super::metadata_store::Identity {
            vault_id: segment.vault_id,
            genesis_key_epoch: segment.epoch,
            trust_anchor: crate::core::index::membership::TrustAnchor {
                vault_id: segment.vault_id,
                genesis_device: crate::core::crypto::DeviceKey::from_seed(&[0x7b; 32])?.device_id(),
                genesis_hash: [7; 32],
            },
            device_seed: [0x6a; 32],
            device_name: "descriptor fixture".into(),
        })?;
        tx.put_raw(Table::SegmentHashes, input.key(), &[8; 32])?;
        let manifest = ObjectName::checkpoint(segment.device, 1, b"descriptor test")?;
        install_verified(&tx, manifest, 1, false, &encoded)?;
        super::super::checkpoint_contributions::insert(&tx, &item, &mut Default::default())?;
        install_verified(&tx, manifest, 2, false, &encoded)?;
        assert!(tx.get_raw(Table::Settings, &row_key)?.is_none());
        let reference = SegmentRef {
            device: segment.device,
            seq: segment.seq,
            hash: [8; 32],
        };
        let row = read_row(&tx, reference)?.expect("pooled admission");
        assert_eq!(row.0.admission_revision, 2);
        assert_eq!(row.resolve(input.key())?, (input.clone(), encoded.len()));
        assert_eq!(provenance(&tx, reference)?, Some((manifest, 2)));

        let pool_key = super::super::checkpoint_contributions::key(item.kind, input.key())?;
        tx.remove_raw(Table::CheckpointContributions, &pool_key)?;
        assert!(matches!(
            super::input(&tx, reference),
            Err(Error::Corrupted(_))
        ));
        Ok(())
    }
}
