//! Source-bound references for replay events whose catalogue has an immutable owner.

use super::metadata_store::{Table, TxRead, WriteTx, decode_segment_key};
use crate::core::index::{IndexRecord, apply::IndexEvent, segment};
use crate::core::wire::{WireValue, database::EpochKeyRow, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;

const PREFIX: &[u8] = b"\0CFSEVOR";

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}

fn original(tx: &impl TxRead, key: &[u8], packet: bool) -> Result<Option<IndexEvent>> {
    let position = key
        .get(..40)
        .ok_or_else(|| invalid("Invalid event position"))?;
    let (device, seq) = decode_segment_key(position)?;
    let ordinal = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&key[40..])?);
    let Some(hash) = tx.segment_hash(&device, seq)? else {
        return Ok(None);
    };
    let (record_body, time_ms) = if packet {
        let Some(bytes) =
            tx.get_raw_bounded(Table::Segments, position, segment::MAX_SEGMENT_BYTES)?
        else {
            return Ok(None);
        };
        let header = segment::peek_header(&bytes)?;
        if header.device != device || header.seq != seq || segment::segment_hash(&bytes) != hash {
            return Err(invalid("Event packet differs from its permanent source"));
        }
        let Some(epoch) = tx.get_sealed::<EpochKeyRow>(Table::EpochKeys, &header.epoch.0)? else {
            return Ok(None);
        };
        if epoch.epoch != header.epoch {
            return Err(invalid("Event packet epoch differs from its key"));
        }
        let crate::core::wire::VersionFile::Key(identity) = tx.crypto().version_file() else {
            return Ok(None);
        };
        let signed = segment::decode_with_pages(
            &bytes,
            &segment::index_key(&epoch.key_secret),
            identity,
            &super::manifest_pages::TxPages(tx),
        )?;
        (
            signed.record_body(ordinal as usize)?.clone(),
            signed.record_commit(ordinal as usize)?.commit_time_ms,
        )
    } else {
        let Some(item) = super::checkpoint_contributions::original_at(tx, position, ordinal)?
        else {
            return Ok(None);
        };
        let retained = super::checkpoint_contributions::open_original(
            tx,
            &item,
            tx.crypto().version_file(),
            &crate::core::storage::manifest_pages::TxPages(tx),
        )?;
        let source = retained.source();
        if source.device != device
            || source.seq != seq
            || source.hash != hash
            || retained.ordinal() != ordinal
        {
            return Err(invalid(
                "Event contribution differs from its permanent source",
            ));
        }
        (
            retained.original().clone(),
            retained.commit().commit_time_ms,
        )
    };
    let record = crate::core::index::decode_record_body(&record_body, device)?;
    if !matches!(record, IndexRecord::PackLocator(_)) {
        return Err(invalid("Event reference is not a pack catalogue"));
    }
    Ok(Some(IndexEvent {
        record,
        record_body,
        device,
        seq,
        ordinal,
        time_ms,
    }))
}

fn write_reference(tx: &WriteTx<'_>, key: &[u8], packet: bool, original: &[u8]) -> Result<()> {
    let reference = pb::LocalIndexEventReference {
        event_digest: blake3::hash(original).as_bytes().to_vec(),
        signed_packet: packet,
    };
    let mut plain = PREFIX.to_vec();
    plain.extend_from_slice(&reference.encode_to_vec());
    let sealed = tx.crypto().seal(Table::IndexEvents.name(), key, &plain)?;
    tx.put_raw(Table::IndexEvents, key, &sealed)
}

pub(super) fn write(tx: &WriteTx<'_>, event: &IndexEvent) -> Result<()> {
    let key = event.key();
    if matches!(event.record, IndexRecord::PackLocator(_)) {
        for packet in [false, true] {
            if let Some(owner) = original(tx, &key, packet)? {
                if owner != *event {
                    return Err(invalid("Event differs from its immutable owner"));
                }
                return write_reference(tx, &key, packet, &event.encode_wire()?);
            }
        }
    }
    tx.put_sealed(Table::IndexEvents, &key, event)
}

fn open_reference(plain: &[u8]) -> Result<Option<pb::LocalIndexEventReference>> {
    let Some(reference) = plain.strip_prefix(PREFIX) else {
        return Ok(None);
    };
    let reference = crate::core::wire::decode_message::<pb::LocalIndexEventReference>(reference)?;
    if reference.event_digest.len() != 32 {
        return Err(invalid("Invalid event reference digest length"));
    }
    Ok(Some(reference))
}

pub(super) fn resolve(tx: &impl TxRead, key: &[u8], plain: &[u8]) -> Result<Option<Vec<u8>>> {
    let Some(reference) = open_reference(plain)? else {
        return Ok(None);
    };
    let event = original(tx, key, reference.signed_packet)?
        .ok_or_else(|| invalid("Immutable event owner is missing"))?;
    let encoded = event.encode_wire()?;
    if blake3::hash(&encoded).as_bytes().as_slice() != reference.event_digest {
        return Err(invalid("Event digest differs from its immutable owner"));
    }
    Ok(Some(encoded))
}

/// The execution oracle omits the general admission pool. Keep the exact
/// admission witnesses required by event references copied from its baseline.
pub(in crate::core) fn copy_replay_admissions(
    source: &impl TxRead,
    target: &WriteTx<'_>,
) -> Result<u64> {
    use super::checkpoint_contributions::{MAX_BYTES, descriptor_position};
    use crate::core::index::checkpoint::ContributionKind;

    let scope = Table::CheckpointContributions;
    let events = Table::IndexEvents;
    source.visit_raw(events, &[], None, |key, sealed| {
        if sealed.len() > 128 || super::local_value_pages::is_page_root(sealed) {
            return Ok(());
        }
        let plain = source.crypto().open(events.name(), key, sealed)?;
        let Some(reference) = open_reference(&plain)? else {
            return Ok(());
        };
        if reference.signed_packet {
            return Ok(());
        }
        resolve(source, key, &plain)?;
        let (position, ordinal) = key.split_at(40);
        let descriptor = descriptor_position(position);
        if target.get_raw_prefix(scope, &descriptor, 0)?.is_none()
            && let Some(value) = source.get_raw_bounded(scope, &descriptor, MAX_BYTES)?
        {
            target.put_raw(scope, &descriptor, &value)?;
        }
        let owner = [position, &[ContributionKind::Locators as u8], ordinal].concat();
        let value = source
            .get_raw_bounded(scope, &owner, MAX_BYTES)?
            .ok_or_else(|| invalid("Event admission owner disappeared"))?;
        target.put_raw(scope, &owner, &value)
    })?;
    target.row_count(scope)
}

/// Move a packet-backed catalogue to an admissible checkpoint owner or retain
/// the exact event for offline replay before releasing its packet.
pub(in crate::core) fn retain_before_packet_drop(tx: &WriteTx<'_>, position: &[u8]) -> Result<()> {
    let end = crate::core::helpers::prefix_end(position);
    let mut keys = Vec::new();
    tx.visit_raw(Table::IndexEvents, position, Some(&end), |key, sealed| {
        // Inline references fit within this fixed envelope. Paged originals
        // have their own outer framing and are already independently owned.
        if sealed.len() <= 128 && !super::local_value_pages::is_page_root(sealed) {
            let plain = tx.crypto().open(Table::IndexEvents.name(), key, sealed)?;
            if let Some(reference) = plain.strip_prefix(PREFIX)
                && crate::core::wire::decode_message::<pb::LocalIndexEventReference>(reference)?
                    .signed_packet
            {
                keys.push(key.to_vec());
            }
        }
        Ok(())
    })?;
    for key in keys {
        let event = tx
            .get_sealed::<IndexEvent>(Table::IndexEvents, &key)?
            .ok_or_else(|| invalid("Event disappeared before packet retirement"))?;
        if let Some(retained) = original(tx, &key, false)? {
            if retained != event {
                return Err(invalid(
                    "Event differs from retained contribution at packet retirement",
                ));
            }
            write_reference(tx, &key, false, &event.encode_wire()?)?;
        } else {
            tx.put_sealed(Table::IndexEvents, &key, &event)?;
        }
    }
    Ok(())
}
