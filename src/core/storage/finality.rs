//! Finality checks over the admitted anchor archive.
use super::metadata_store::{Table, TxRead};
use crate::core::index::{
    MembershipView, SegmentRef,
    membership::{AuthorityEvent, TrustAnchor},
};
use crate::core::{Error, Result};

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}
/// Validate return claims against independently admitted immutable proofs.
/// A signed anchor hash or a checkpoint claim cannot create this authority.
pub(in crate::core) fn validate_active_records(
    tx: &impl TxRead,
    source: &crate::core::index::Segment,
) -> Result<()> {
    let identity = tx.identity()?;
    if source.vault_id != identity.vault_id {
        return Err(invalid("Source base belongs to another vault"));
    }
    // A source's complete past is its base cut joined with its lists, so it
    // covers that anchor's past by construction.
    source.causality.base.validate_source(source)?;
    for (ordinal, record) in source.records.iter().enumerate() {
        if !matches!(record, crate::core::index::IndexRecord::MemberActive) {
            continue;
        }
        let crate::core::index::SourceBase::Anchor(base_anchor) = source.causality.base else {
            return Err(invalid("MemberActive requires an admitted anchor base"));
        };
        let latest = super::anchor_archive::closed_position(tx, source.device)?
            .ok_or_else(|| invalid("MemberActive author has no closed position"))?;
        let closed = SegmentRef {
            device: source.device,
            seq: source
                .seq
                .checked_sub(1)
                .ok_or_else(|| invalid("MemberActive sequence is zero"))?,
            hash: source
                .prev
                .ok_or_else(|| invalid("MemberActive has no predecessor"))?,
        };
        if ordinal != 0
            || closed.seq == 0
            || closed.seq > latest.seq
            || (closed.seq == latest.seq && closed != latest)
        {
            return Err(invalid("MemberActive does not extend the closed position"));
        }
        let identity = tx.identity()?;
        if source.vault_id != identity.vault_id {
            return Err(invalid("MemberActive base belongs to another vault"));
        }
        let frontier = super::anchor_archive::frontier_for_anchor(tx, base_anchor)?;
        let head = super::anchor_archive::head(tx)?
            .ok_or_else(|| invalid("MemberActive has no admitted format-1 anchor"))?;
        let mut base_height = None;
        for height in 1..=head.proof.candidate.height {
            let row = super::anchor_archive::at_height(tx, height)?
                .ok_or_else(|| invalid("Anchor chain archive is missing"))?;
            if row.proof.candidate.hash()? == base_anchor {
                base_height = Some(height);
                break;
            }
        }
        let base_height =
            base_height.ok_or_else(|| invalid("MemberActive base is not on the admitted chain"))?;
        let keys: std::collections::BTreeMap<_, _> = tx.epoch_keys()?.into_iter().collect();
        let mut events = Vec::new();
        let mut originals = Vec::new();
        tx.visit_raw(Table::AuthoritySegments, &[], None, |position, bytes| {
            originals.push((position.to_vec(), bytes.to_vec()));
            Ok(())
        })?;
        for (position, bytes) in originals {
            let header = crate::core::index::segment::verify_signature(&bytes)?;
            if frontier
                .iter()
                .find(|tip| tip.device == header.device)
                .is_none_or(|tip| header.seq > tip.seq)
            {
                continue;
            }
            let key = keys
                .get(&header.epoch)
                .ok_or_else(|| invalid("Finality permission epoch is unavailable"))?;
            let original = crate::core::index::segment::decode_from_epoch_keys(
                &bytes,
                &crate::core::index::segment::index_key(key),
                Some(identity.genesis_key_epoch),
                &keys,
                &crate::core::index::manifest::UnresolvedPages,
            )?;
            if position != super::metadata_store::segment_key(&original.device, original.seq) {
                return Err(invalid("Finality permission original position differs"));
            }
            super::authority_archive::check_mapping(tx, &bytes, &original)?;
            let hash = crate::core::index::segment::segment_hash(&bytes);
            if frontier.iter().any(|tip| {
                tip.device == original.device && tip.seq == original.seq && tip.hash != hash
            }) {
                return Err(invalid("Finality permission tip differs from anchor"));
            }
            let (past, authority) = super::source_clocks::complete(tx, &original, hash)?;
            events.extend(AuthorityEvent::from_source(
                &original, hash, &past, &authority,
            )?);
        }
        let mut boundaries = Vec::new();
        let mut closed_by_base = false;
        for height in 1..=base_height {
            let row = super::anchor_archive::at_height(tx, height)?
                .ok_or_else(|| invalid("Anchor chain archive is missing"))?;
            let cut = &row.proof.candidate.frontier;
            if cut.iter().find(|p| p.device == source.device) == Some(&closed) {
                let declarations =
                    crate::core::index::membership::finality::effective_dormancy_at_cut(
                        &identity.trust_anchor,
                        cut,
                        &events,
                        &boundaries,
                        None,
                    )?;
                if declarations.iter().any(|event| matches!(&event.record, crate::core::index::IndexRecord::MemberDormant(value) if value.device == source.device)) {
                    closed_by_base = true;
                }
            }
            boundaries.push(cut.clone());
        }
        if !closed_by_base {
            return Err(invalid("MemberActive anchor precedes its closure"));
        }
    }
    Ok(())
}
pub(in crate::core) fn rebuild(
    tx: &impl TxRead,
    anchor: &TrustAnchor,
    events: &[AuthorityEvent],
    cut: Option<&[SegmentRef]>,
    cache: Option<&mut crate::core::index::membership::finality::FrozenMembershipCache>,
) -> Result<MembershipView> {
    MembershipView::rebuild_finalized_cached(
        anchor,
        events,
        &super::anchor_archive::boundaries(tx, cut)?,
        cache,
    )
}

/// All permanent signature-verified permission inputs, including sparse proof sources.
pub(in crate::core) fn archived_rebuild<K: std::ops::Deref<Target = [u8; 32]>>(
    tx: &impl TxRead,
    keys: &std::collections::BTreeMap<crate::core::index::KeyEpoch, K>,
) -> Result<Option<MembershipView>> {
    if super::anchor_archive::head(tx)?.is_none() {
        return Ok(None);
    }
    let mut packets = Vec::new();
    tx.visit_raw(Table::AuthoritySegments, &[], None, |position, encoded| {
        packets.push((position.to_vec(), encoded.to_vec()));
        Ok(())
    })?;
    let mut events = Vec::new();
    for (position, bytes) in packets {
        let header = crate::core::index::segment::verify_signature(&bytes)?;
        if let Some(closed) = super::anchor_archive::closed_position(tx, header.device)? {
            if header.seq > closed.seq {
                let first_key = super::metadata_store::segment_key(&header.device, closed.seq + 1);
                let Some(first_bytes) = tx
                    .get_plain::<Vec<u8>>(Table::Segments, &first_key)?
                    .or(tx.get_plain::<Vec<u8>>(Table::AuthoritySegments, &first_key)?)
                else {
                    continue;
                };
                let first_header = crate::core::index::segment::verify_signature(&first_bytes)?;
                let secret = keys
                    .get(&first_header.epoch)
                    .ok_or_else(|| invalid("Return epoch is unavailable"))?;
                let first = crate::core::index::segment::decode_index_segment(
                    &first_bytes,
                    secret,
                    tx.crypto().object_identity_key(),
                    &super::manifest_pages::TxPages(tx),
                )?;
                if !matches!(
                    first.records.first(),
                    Some(crate::core::index::IndexRecord::MemberActive)
                ) {
                    continue;
                }
                validate_active_records(tx, &first)?;
                if tx
                    .segment_meta(&header.device, header.seq)?
                    .is_none_or(|meta| {
                        meta.hash != crate::core::index::segment::segment_hash(&bytes)
                    })
                {
                    continue;
                }
            }
        }
        let key = keys
            .get(&header.epoch)
            .ok_or_else(|| invalid("Finality permission epoch is unavailable"))?;
        let source = crate::core::index::segment::decode_index_segment(
            &bytes,
            key,
            tx.crypto().object_identity_key(),
            &super::manifest_pages::TxPages(tx),
        )?;
        if position != super::metadata_store::segment_key(&source.device, source.seq) {
            return Err(invalid("Finality permission original position differs"));
        }
        super::authority_archive::check_mapping(tx, &bytes, &source)?;
        let hash = crate::core::index::segment::segment_hash(&bytes);
        let (past, authority) = super::source_clocks::complete(tx, &source, hash)?;
        events.extend(AuthorityEvent::from_source(
            &source, hash, &past, &authority,
        )?);
    }
    Ok(Some(rebuild(
        tx,
        &tx.identity()?.trust_anchor,
        &events,
        None,
        None,
    )?))
}
