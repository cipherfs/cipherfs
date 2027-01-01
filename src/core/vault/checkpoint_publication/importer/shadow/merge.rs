//! Merge complete admitted and frozen ordinary originals before any selection.
use super::*;
use crate::core::storage::checkpoint_contributions::DescriptorCache;
use crate::core::storage::checkpoint_merge::{self as pool, Original, Progress};

pub(super) fn step(
    inner: &VaultInner,
    name: ObjectName,
    row: &Registration,
    shadow: &Shadow,
    mut state: State,
) -> Result<CheckpointShadowProgress> {
    if state.0.phase >= SHADOW_MERGED {
        return report(row, &state);
    }
    let primary = inner.db.read()?;
    let tx = shadow.db.write()?;
    let mut p = if state.0.phase == SHADOW_RETAINED {
        if tx.get_raw(Table::Settings, pool::PROGRESS)?.is_some() {
            return Err(invalid("Unstarted merge already has progress"));
        }
        Progress::fresh()
    } else {
        tx.get_sealed_bounded::<Progress>(Table::Settings, pool::PROGRESS, 32 * 1024 + 128)?
            .ok_or_else(|| invalid("Checkpoint original merge progress is missing"))?
    };
    let registration = super::super::store::registration(inner, name)?;
    let manifest = claim(inner, name, &registration)?;
    let before = p.0.original_count;
    let before_visited = p.0.visited_input_count;
    let before_position = tracing::enabled!(target: "cipherfs_measurement", tracing::Level::DEBUG)
        .then(|| p.0.clone());
    let collect_started = std::time::Instant::now();
    let options = row.options()?;
    if p.0.phase == pool::ADMITTED {
        let enrollment = super::super::enrollment_archive_for_checkpoint(inner, &primary, name)?;
        let base = if let Some(archive) = &enrollment
            && manifest.base_anchor != inner.trust_anchor.genesis_hash
        {
            Some((
                &archive.chain,
                manifest.base_anchor,
                archive.proof.candidate.hash()?,
                archive.chain.proven_frontier(manifest.base_anchor)?,
            ))
        } else {
            None
        };
        let mut descriptors = DescriptorCache::default();
        for _ in 0..options.step_max_count {
            let visited = p.0.visited_input_count;
            admitted_step(&tx, &mut descriptors, &mut p, options.step_max_bytes, base)?;
            if p.0.phase != pool::ADMITTED || p.0.visited_input_count == visited {
                break;
            }
        }
    } else {
        // Newly admitted permissions live in the private permanent archive.
        // Their original records are intentionally absent from business
        // contribution shards, but must enter the same exact execution pool.
        let archived = shadow.db.read()?;
        let source = if p.0.phase == pool::CONTAINERS && p.0.container_table_index == 2 {
            &archived
        } else {
            &primary
        };
        let enrollment = super::super::enrollment_archive_for_checkpoint(inner, &primary, name)?;
        let returning = enrollment
            .as_ref()
            .map(|archive| archive.is_staged_return(&primary, inner.device_id))
            .transpose()?
            .unwrap_or(false)
            .then_some(inner.device_id);
        tracing::debug!(
            target: "cipherfs_measurement",
            ordinary_container_count = ?primary.row_count(Table::Segments),
            bootstrap_container_count = ?primary.row_count(Table::BootstrapSources),
            permanent_authority_container_count = ?archived.row_count(Table::AuthoritySegments),
            "checkpoint shadow source registry"
        );
        pool::collect_step(
            source,
            &tx,
            inner.device_id,
            &mut p,
            pool::Options {
                step_max_count: options.step_max_count,
                step_max_bytes: options.step_max_bytes,
                returning,
            },
            |bytes| {
                let header = crate::core::index::segment::verify_signature(bytes)?;
                let key = inner
                    .index_keys
                    .get(&header.epoch)
                    .ok_or_else(|| invalid("Frozen signed original index key is unavailable"))?;
                let source = inner.decode_index_segment(bytes, key)?;
                if source.vault_id != inner.vault_id {
                    return Err(invalid("Frozen original belongs to another vault"));
                }
                if matches!(source.causality.base, crate::core::index::SourceBase::Anchor(base) if base != inner.trust_anchor.genesis_hash)
                {
                    if let Some(archive) = &enrollment {
                        archive.chain.validate_source(&source)?;
                    } else {
                        crate::core::storage::finality::validate_active_records(&tx, &source)?;
                    }
                } else {
                    source.causality.base.verify_bootstrap(
                        &source,
                        crate::core::index::segment::segment_hash(bytes),
                        &inner.trust_anchor,
                    )?;
                }
                Ok(source)
            },
            |source, ordinal| {
                if manifest
                    .frontier
                    .iter()
                    .any(|tip| tip.device == source.device && source.seq <= tip.seq)
                {
                    let pre_base = if manifest.base_anchor == inner.trust_anchor.genesis_hash {
                        false
                    } else if let Some(archive) = &enrollment {
                        archive
                            .chain
                            .proven_frontier(manifest.base_anchor)?
                            .iter()
                            .any(|tip| tip.device == source.device && source.seq <= tip.seq)
                    } else {
                        crate::core::storage::anchor_archive::frontier_for_anchor(
                            &tx,
                            manifest.base_anchor,
                        )?
                        .iter()
                        .any(|tip| tip.device == source.device && source.seq <= tip.seq)
                    };
                    check_known_original(&tx, source, ordinal, pre_base)?;
                }
                Ok(())
            },
        )?;
    }
    tracing::debug!(
        target: "cipherfs_measurement",
        elapsed_ms = collect_started.elapsed().as_millis(),
        phase = p.0.phase,
        container_table_index = p.0.container_table_index,
        visited = p.0.visited_input_count,
        visited_delta = p.0.visited_input_count - before_visited,
        next_ordinal = p.0.next_ordinal,
        cursor_changed = before_position.as_ref().is_some_and(|prior| *prior != p.0),
        "checkpoint shadow collect"
    );
    state.0.phase = if p.0.phase == pool::COMPLETE {
        // Admission remains in the frozen import. Release the staging tree
        // in this commit so the projection can reuse its pages.
        let native = tx.coordinated_transaction()?;
        if !native.delete_table(inputs::CANDIDATES).map_err(db_error)? {
            return Err(invalid("Checkpoint original candidate table is missing"));
        }
        drop(native.open_table(inputs::CANDIDATES).map_err(db_error)?);
        SHADOW_MERGED
    } else {
        SHADOW_MERGING
    };
    state.0.merged_original_record_count = p.0.original_count;
    tx.put_sealed(Table::Settings, pool::PROGRESS, &p)?;
    inputs::capture_counts(&tx, &mut state)?;
    tx.put_sealed(Table::Settings, PROGRESS, &state)?;
    drop(primary);
    tx.commit()?;
    if p.0.original_count > before {
        shadow_exit("after-merged-original");
    }
    if p.0.phase == pool::COMPLETE {
        shadow_exit("after-originals-merged");
    }
    report(row, &shadow.state(row)?)
}
fn admitted_step(
    tx: &crate::core::storage::metadata_store::WriteTx<'_>,
    descriptors: &mut DescriptorCache,
    p: &mut Progress,
    max_bytes: usize,
    base: Option<(
        &crate::core::storage::anchor_archive::ArchivedChain,
        [u8; 32],
        [u8; 32],
        &[SegmentRef],
    )>,
) -> Result<()> {
    use std::ops::Bound::{Excluded, Unbounded};
    let native = tx.coordinated_transaction()?;
    let table = native.open_table(inputs::CANDIDATES).map_err(db_error)?;
    let lower = if p.0.after_key.is_none() {
        Unbounded
    } else {
        Excluded(p.0.after_key.as_deref().unwrap_or_default())
    };
    let next = table
        .range((lower, Unbounded))
        .map_err(db_error)?
        .next()
        .transpose()
        .map_err(db_error)?;
    let Some((key, value)) = next else {
        p.next_phase();
        return Ok(());
    };
    let key = key.value().to_vec();
    let item = inputs::open_candidate(tx, descriptors, &key, value.value())?;
    let device = DeviceId(crate::core::helpers::try_bytes_into(&key[..32])?);
    let seq = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key[32..40])?);
    let record = if let Some((_chain, base_anchor, anchor, frontier)) = base
        && seq <= super::super::super::sources::compacted_descriptor_count(frontier, device)
    {
        let desc = descriptors.get(
            tx,
            ContributionKind::SegmentDescriptors,
            &item.contribution.key()[..40],
        )?;
        let expanded = crate::core::index::checkpoint_inputs::expand_segment_input(
            desc.contribution.key(),
            desc.contribution.value(),
            &|epoch| tx.proof_index_key(epoch),
        )?;
        let record =
            crate::core::index::checkpoint_inputs::CheckpointOriginalRecord::from_record_and_descriptor(
                item.kind,
                &item.contribution,
                &expanded,
                tx.crypto().version_file(),
                &crate::core::storage::manifest_pages::TxPages(tx),
            )?;
        crate::core::storage::source_clocks::record_anchored_original(
            tx,
            &record,
            base_anchor,
            anchor,
        )?;
        record
    } else {
        let hash = tx
            .segment_hash(&device, seq)?
            .ok_or_else(|| invalid("Admitted original source hash is missing"))?;
        let (source, _) =
            crate::core::storage::checkpoint_sources::read(tx, SegmentRef { device, seq, hash })?;
        source.record_with_file(
            item.kind,
            &item.contribution,
            tx.crypto().version_file(),
            &crate::core::storage::manifest_pages::TxPages(tx),
        )?
    };
    let original = Original {
        source: record.source(),
        ordinal: record.ordinal(),
        epoch: record.key_epoch(),
        time_ms: record.commit().commit_time_ms,
        record_body: record.original().clone(),
        eligible: true,
    };
    if !pool::insert(tx, &original, p, max_bytes)? {
        return Ok(());
    }
    p.visited()?;
    p.0.after_key = Some(key);
    Ok(())
}
pub(super) fn check_progress(
    tx: &crate::core::storage::metadata_store::ReadTx<'_>,
    state: &State,
    verify_data: bool,
) -> Result<()> {
    let count = pool::count(tx)?;
    if count != state.0.merged_original_record_count
        || (state.0.phase < SHADOW_MERGING && count != 0)
    {
        return Err(invalid("Checkpoint merged original count differs"));
    }
    let progress =
        tx.get_sealed_bounded::<Progress>(Table::Settings, pool::PROGRESS, 32 * 1024 + 128)?;
    if state.0.phase < SHADOW_MERGING {
        if progress.is_some() {
            return Err(invalid("Checkpoint merge progress precedes its phase"));
        }
    } else {
        let p = progress.ok_or_else(|| invalid("Checkpoint original merge progress is missing"))?;
        if p.0.original_count != count
            || (p.0.phase == pool::COMPLETE) != (state.0.phase >= SHADOW_MERGED)
            || (p.0.phase != pool::ADMITTED && count < state.0.retained_original_record_count)
        {
            return Err(invalid(
                "Checkpoint merge phase and exact coverage disagree",
            ));
        }
    }
    if verify_data {
        pool::check_rows(tx, count)?;
    }
    Ok(())
}

fn check_known_original(
    tx: &crate::core::storage::metadata_store::WriteTx<'_>,
    source: &crate::core::index::Segment,
    ordinal: u32,
    pre_base: bool,
) -> Result<()> {
    let record = &source.records[ordinal as usize];
    // Manifest pages travel by digest, authority inputs in authority_archive_pages,
    // and finality proof records in SegmentDescriptors.proof_source — never in CANDIDATES.
    if crate::core::index::membership::is_membership_input(record)
        || matches!(
            record,
            IndexRecord::CheckpointAttestation(_)
                | IndexRecord::AnchorCandidate(_)
                | IndexRecord::AnchorVoteV1(_)
                | IndexRecord::ReclamationPlan(_)
                | IndexRecord::ReclamationCompleted(_)
                | IndexRecord::Manifest(_)
        )
    {
        return Ok(());
    }
    let key = [
        crate::core::storage::metadata_store::segment_key(&source.device, source.seq).as_slice(),
        &ordinal.to_be_bytes(),
    ]
    .concat();
    let table = tx
        .coordinated_transaction()?
        .open_table(inputs::CANDIDATES)
        .map_err(db_error)?;
    let Some(value) = table.get(key.as_slice()).map_err(db_error)? else {
        // Pre-base records (retired versions, superseded positions, finalized retirements)
        // are deterministically pruned from the checkpoint at base_anchor.
        if pre_base {
            return Ok(());
        }
        return Err(invalid(
            "Known signed original is absent from complete admitted source inputs",
        ));
    };
    let item = inputs::open_candidate(tx, &mut DescriptorCache::default(), &key, value.value())?;
    let _hash = tx
        .segment_hash(&source.device, source.seq)?
        .ok_or_else(|| invalid("Known signed original has no permanent source"))?;
    let expected = Contribution::original_record_input(source, ordinal)?;
    if item.contribution.value() != expected
        || item.contribution.commit_time_ms()
            != source.record_commit(ordinal as usize)?.commit_time_ms
    {
        return Err(invalid(
            "Admitted original differs from the retained signed carrier",
        ));
    }
    Ok(())
}
