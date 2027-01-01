//! Single-record immutable owner-slot pack publication.

use super::{IndexRecord, MembershipView, Segment, SegmentRef, apply::IndexEvent};
use crate::core::storage::{
    metadata_store::{TxRead, WriteTx},
    pack_slots,
};
use crate::core::{Error, Result};

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}

pub(in crate::core) fn admit_batch(
    tx: &WriteTx<'_>,
    parts: &[&Segment],
    membership: &MembershipView,
) -> Result<()> {
    for part in parts {
        if !membership.can_write_at(&part.device, part.seq) {
            continue;
        }
        for (ordinal, record) in part.records.iter().enumerate() {
            let IndexRecord::PackLocator(locator) = record else {
                continue;
            };
            let pack_id = locator
                .pack
                .pack_id()
                .ok_or_else(|| invalid("Pack locator does not name a pack"))?;
            if pack_id.owner() != part.device {
                return Err(invalid("Only the slot owner can publish its pack"));
            }
            let meta = tx
                .segment_meta(&part.device, part.seq)?
                .ok_or_else(|| invalid("Pack publication source metadata is missing"))?;
            let units_root = crate::core::storage::checkpoint_pack::locator_root(pack_id, locator)?;
            let intern_id = pack_slots::publish(
                tx,
                pack_id,
                units_root,
                SegmentRef {
                    device: part.device,
                    seq: part.seq,
                    hash: meta.hash,
                },
                ordinal as u32,
            )?;
            tx.install_pack_catalogue(intern_id, locator)?;
        }
    }
    Ok(())
}

/// Rebuild physical catalogue admission from original PackLocator events.
pub(in crate::core) fn replay(
    tx: &WriteTx<'_>,
    events: &[IndexEvent],
    membership: &MembershipView,
) -> Result<()> {
    for event in events {
        let IndexRecord::PackLocator(locator) = &event.record else {
            continue;
        };
        if !membership.can_write_at(&event.device, event.seq) {
            continue;
        }
        event.validate_original()?;
        let pack_id = locator
            .pack
            .pack_id()
            .ok_or_else(|| invalid("Pack replay locator does not name a pack"))?;
        if pack_id.owner() != event.device {
            return Err(invalid("Pack replay owner differs"));
        }
        let meta = tx
            .segment_meta(&event.device, event.seq)?
            .ok_or_else(|| invalid("Pack replay publication metadata is missing"))?;
        let units_root = crate::core::storage::checkpoint_pack::locator_root(pack_id, locator)?;
        let intern_id = pack_slots::publish(
            tx,
            pack_id,
            units_root,
            SegmentRef {
                device: event.device,
                seq: event.seq,
                hash: meta.hash,
            },
            event.ordinal,
        )?;
        tx.install_pack_catalogue(intern_id, locator)?;
    }
    Ok(())
}
