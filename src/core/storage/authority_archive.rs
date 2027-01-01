//! Immutable permission originals, including complete atomic companions.

use super::metadata_store::{Table, TxRead, WriteTx, segment_key};
use crate::core::index::{
    AuthorityRef, IndexRecord, Segment, apply::IndexEvent, authority, segment,
};
use crate::core::wire::{WireValue, generated as pb};
use crate::core::{Error, Result};
use prost::Message;

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}

/// Visit exact signed authority and retention-policy carriers at an anchor cut.
/// Include permission atomic companions and exact dormancy observations.
pub(in crate::core) fn visit_anchor_sources(
    tx: &impl TxRead,
    cut: &[crate::core::index::SegmentRef],
    _base: &[crate::core::index::SegmentRef],
    mut archived: impl FnMut(crate::core::DeviceId, u64) -> Result<Option<Vec<u8>>>,
    mut visit: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    use crate::core::storage::metadata_store::decode_segment_key;
    use std::collections::{BTreeMap, BTreeSet};

    let limits: BTreeMap<_, _> = cut.iter().map(|tip| (tip.device, tip.seq)).collect();
    let mut positions = BTreeSet::new();
    let covered = |device, seq| limits.get(&device).is_some_and(|limit| seq <= *limit);
    tx.visit_raw(Table::AuthoritySegments, &[], None, |key, _| {
        let (device, seq) = decode_segment_key(key)?;
        if covered(device, seq) {
            positions.insert((device, seq));
        }
        Ok(())
    })?;
    tx.visit_raw(Table::AuthorIndex, &[], None, |key, _| {
        if !matches!(key.get(44), Some(9 | 28)) {
            return Ok(());
        }
        let (device, seq) = decode_segment_key(&key[..40])?;
        if !covered(device, seq) {
            return Ok(());
        }
        if key[44] == 9 {
            positions.insert((device, seq));
            return Ok(());
        }
        let event = tx
            .get_sealed::<IndexEvent>(Table::AuthorityInputs, &key[..44])?
            .ok_or_else(|| invalid("Anchor dormancy original is missing"))?;
        let IndexRecord::MemberDormant(value) = event.record else {
            return Err(invalid("Anchor dormancy index differs from its original"));
        };
        let observed = value.last_position;
        if !covered(observed.device, observed.seq)
            || tx.segment_hash(&observed.device, observed.seq)? != Some(observed.hash)
        {
            return Err(invalid("Anchor dormancy observation differs from the cut"));
        }
        positions.insert((observed.device, observed.seq));
        Ok(())
    })?;
    for (device, seq) in positions {
        let key = segment_key(&device, seq);
        let bytes = if let Some(bytes) = tx.get_raw(Table::AuthoritySegments, &key)? {
            bytes
        } else if let Some(bytes) = tx.get_raw(Table::Segments, &key)? {
            bytes
        } else if let Some(bytes) = tx.get_raw(Table::BootstrapSources, &key)? {
            bytes
        } else if let Some(bytes) = tx.get_sealed::<Vec<u8>>(
            Table::Settings,
            &[super::checkpoint_attestations::ORIGINAL, key.as_slice()].concat(),
        )? {
            bytes
        } else {
            archived(device, seq)?.ok_or_else(|| invalid("Anchor authority evidence is missing"))?
        };
        let header = segment::verify_signature(&bytes)?;
        if header.device != device
            || header.seq != seq
            || tx.segment_hash(&device, seq)? != Some(segment::segment_hash(&bytes))
        {
            return Err(invalid("Anchor authority carrier differs from the cut"));
        }
        visit(&bytes)?;
    }
    Ok(())
}

fn counter_key(reference: AuthorityRef) -> [u8; 40] {
    segment_key(&reference.device, reference.authority_seq)
}

struct Mapping(AuthorityRef);
impl WireValue for Mapping {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(self.0.to_proto()?.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value: pb::AuthorityRef = crate::core::wire::decode_message(bytes)?;
        let result = Self(AuthorityRef::from_proto(&value)?);
        if result.encode_wire()? != bytes {
            return Err(invalid("Noncanonical permission counter mapping"));
        }
        Ok(result)
    }
}

/// Called only for an independently verified permission segment (`carries_authority == true`).
pub(in crate::core) fn record(tx: &WriteTx<'_>, bytes: &[u8], source: &Segment) -> Result<()> {
    let header = segment::verify_signature(bytes)?;
    let hash = segment::segment_hash(bytes);
    if header.device != source.device || header.seq != source.seq || header.epoch != source.epoch {
        return Err(invalid(
            "Permission original differs from its signed carrier",
        ));
    }
    authority::validate_signed(source)?;
    if !authority::carries_authority(source) {
        return Err(invalid("Authority archive requires a permission segment"));
    }
    let key = segment_key(&source.device, source.seq);
    let old = tx.get_plain::<Vec<u8>>(Table::AuthoritySegments, &key)?;
    if old.as_deref().is_some_and(|old| old != bytes) {
        return Err(invalid("Permanent permission original would change"));
    }
    let reference = AuthorityRef {
        device: source.device,
        authority_seq: source.causality.authority.sequence,
        segment_seq: source.seq,
        hash,
    };
    let map_key = counter_key(reference);
    let mapping = tx.get_sealed::<Mapping>(Table::AuthorityMap, &map_key)?;
    if let Some(mapping) = mapping {
        if mapping.0 != reference || old.is_none() {
            return Err(invalid(
                "Permission counter mapping would change or has lost its original",
            ));
        }
    } else {
        if old.is_some() {
            return Err(invalid(
                "Permanent permission original has lost its counter mapping",
            ));
        }
        tx.put_sealed(Table::AuthorityMap, &map_key, &Mapping(reference))?;
    }
    if old.is_none() {
        tx.put_plain(Table::AuthoritySegments, &key, &bytes.to_vec())?;
    }
    Ok(())
}

/// Resolve one immutable authority counter without scanning ordinary history.
pub(in crate::core) fn at_counter(
    tx: &impl TxRead,
    author: crate::core::DeviceId,
    sequence: u64,
) -> Result<AuthorityRef> {
    if sequence == 0 {
        return Err(invalid("Permission counter must be positive"));
    }
    let mapping = tx
        .get_sealed::<Mapping>(Table::AuthorityMap, &segment_key(&author, sequence))?
        .ok_or_else(|| invalid("Permanent permission counter mapping is missing"))?;
    if mapping.0.device != author || mapping.0.authority_seq != sequence {
        return Err(invalid("Permission counter mapping key differs"));
    }
    read(tx, mapping.0)?;
    Ok(mapping.0)
}

pub(in crate::core) fn read(tx: &impl TxRead, reference: AuthorityRef) -> Result<Vec<u8>> {
    reference.to_proto()?;
    let mapping = tx
        .get_sealed::<Mapping>(Table::AuthorityMap, &counter_key(reference))?
        .ok_or_else(|| invalid("Permanent permission counter mapping is missing"))?;
    if mapping.0 != reference {
        return Err(invalid(
            "Permission counter names a different original signed position",
        ));
    }
    let bytes = tx
        .get_plain::<Vec<u8>>(
            Table::AuthoritySegments,
            &segment_key(&reference.device, reference.segment_seq),
        )?
        .ok_or_else(|| invalid("Permanent permission original is missing"))?;
    let header = segment::verify_signature(&bytes)?;
    if header.device != reference.device
        || header.seq != reference.segment_seq
        || segment::segment_hash(&bytes) != reference.hash
    {
        return Err(invalid("Permanent permission original identity differs"));
    }
    Ok(bytes)
}

pub(in crate::core) fn validate_source(source: &Segment, reference: AuthorityRef) -> Result<()> {
    if source.device != reference.device
        || source.seq != reference.segment_seq
        || source.causality.authority.sequence != reference.authority_seq
        || !authority::carries_authority(source)
    {
        return Err(invalid(
            "Permission mapping points to an ordinary or different counter source",
        ));
    }
    Ok(())
}

pub(in crate::core) fn check_mapping(
    tx: &impl TxRead,
    bytes: &[u8],
    source: &Segment,
) -> Result<()> {
    if !authority::carries_authority(source) {
        return Ok(());
    }
    let reference = AuthorityRef {
        device: source.device,
        authority_seq: source.causality.authority.sequence,
        segment_seq: source.seq,
        hash: segment::segment_hash(bytes),
    };
    if read(tx, reference)? != bytes {
        return Err(invalid("Archived permission bytes differ"));
    }
    Ok(())
}

pub(in crate::core) fn visit_mappings(
    tx: &impl TxRead,
    mut visitor: impl FnMut(AuthorityRef) -> Result<()>,
) -> Result<()> {
    tx.visit_raw(Table::AuthorityMap, &[], None, |key, _| {
        let mapping = tx
            .get_sealed::<Mapping>(Table::AuthorityMap, key)?
            .ok_or_else(|| invalid("Permission mapping disappeared"))?;
        if key != counter_key(mapping.0) {
            return Err(invalid("Permission mapping key differs"));
        }
        visitor(mapping.0)
    })
}
