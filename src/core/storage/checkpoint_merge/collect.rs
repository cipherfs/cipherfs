//! Frozen ordinary sources enter the same pool as complete checkpoint originals.
use super::*;
use crate::core::index::{FileId, Segment, VersionId};
use crate::core::storage::entry_store;
use crate::core::storage::local_value_pages::{ByteBudget, LOCAL_VALUE_PAGE_BYTES, SourceReader};
use crate::core::storage::metadata_store::{StoredVersion, Table};
use std::ops::Bound::{Excluded, Unbounded};

pub(in crate::core) struct Options {
    pub(in crate::core) step_max_count: usize,
    pub(in crate::core) step_max_bytes: usize,
    pub(in crate::core) returning: Option<DeviceId>,
}
pub(in crate::core) fn collect_step(
    primary: &ReadTx<'_>,
    tx: &WriteTx<'_>,
    own: DeviceId,
    p: &mut Progress,
    options: Options,
    decode: impl Fn(&[u8]) -> Result<Segment>,
    verify: impl Fn(&Segment, u32) -> Result<()>,
) -> Result<()> {
    if p.0.phase == CONTAINERS {
        return container_step(primary, tx, p, options, decode, verify);
    }
    let mut scan_budget = ByteBudget::default();
    let mut copy_budget = ByteBudget::original_copy();
    for _ in 0..options.step_max_count {
        let before = (p.0.phase, p.0.visited_input_count);
        match p.0.phase {
            VERSIONS => version_step(
                primary,
                tx,
                p,
                options.step_max_bytes,
                &mut scan_budget,
                &mut copy_budget,
                options.returning,
            )?,
            EVENTS => event_step(primary, tx, p, Table::IndexEvents, options.step_max_bytes)?,
            AUTHORITY => event_step(
                primary,
                tx,
                p,
                Table::AuthorityInputs,
                options.step_max_bytes,
            )?,
            OWN => own_step(primary, tx, own, p, options.step_max_bytes)?,
            COMPLETE => return Ok(()),
            ACTIVE_CARRIERS => retained_step(primary, tx, p, options.step_max_bytes)?,
            _ => {
                return Err(invalid(
                    "Original merge has not completed its admitted input prefix",
                ));
            }
        }
        if p.0.phase != before.0 || p.0.visited_input_count == before.1 {
            break;
        }
    }
    Ok(())
}

fn next(primary: &ReadTx<'_>, table: Table, after: &[u8]) -> Result<Option<Vec<u8>>> {
    let native = primary
        .native()
        .open_table(table.definition())
        .map_err(db_error)?;
    let lower = if after.is_empty() {
        Unbounded
    } else {
        Excluded(after)
    };
    native
        .range((lower, Unbounded))
        .map_err(db_error)?
        .next()
        .transpose()
        .map_err(db_error)
        .map(|row| row.map(|(key, _)| key.value().to_vec()))
}
fn eligible(primary: &impl TxRead, device: DeviceId, seq: u64) -> Result<bool> {
    Ok(primary
        .frontier(&device)?
        .is_some_and(|f| seq <= f.applied_seq))
}
fn from_version(
    primary: &ReadTx<'_>,
    tx: &WriteTx<'_>,
    version: StoredVersion,
) -> Result<Original> {
    version.validate_original()?;
    let applies = eligible(primary, version.device, version.seq)?;
    if applies {
        super::super::source_index::require_version(primary, &version)?;
    }
    let hash = tx
        .segment_hash(&version.device, version.seq)?
        .ok_or_else(|| invalid("Frozen original has no permanent source"))?;
    Ok(Original {
        source: SegmentRef {
            device: version.device,
            seq: version.seq,
            hash,
        },
        ordinal: version.ordinal,
        epoch: version.epoch,
        time_ms: version.time_ms,
        eligible: eligible(tx, version.device, version.seq)?,
        record_body: version.original_record_body,
    })
}
fn finish_version(p: &mut Progress) {
    p.0.after_key = Some(std::mem::take(&mut p.0.pending_key));
    p.0.archived = false;
    p.0.input_bytes = None;
    p.0.input_version = None;
    p.0.selected_position.clear();
}
fn version_step(
    primary: &ReadTx<'_>,
    tx: &WriteTx<'_>,
    p: &mut Progress,
    max_bytes: usize,
    scan_budget: &mut ByteBudget,
    copy_budget: &mut ByteBudget,
    returning: Option<DeviceId>,
) -> Result<()> {
    if p.0.pending_key.is_empty() {
        let Some(key) = entry_store::location_page(primary, p.0.after_key.as_deref(), 1)?
            .pop()
            .map(|(key, _, _)| key.to_vec())
        else {
            p.next_phase();
            return Ok(());
        };
        if key.len() != 32 {
            return Err(invalid("Frozen version identity key differs"));
        }
        p.0.pending_key = key;
        p.0.input_bytes = Some(Default::default());
        p.0.input_version = Some(super::super::original_input_scan::fresh());
    }
    let id = VersionId(crate::core::helpers::try_bytes_into(&p.0.pending_key)?);
    let row = entry_store::location(primary, &id)?
        .ok_or_else(|| invalid("Frozen original location is missing"))?;
    let file = FileId(crate::core::helpers::try_bytes_into(&row.file_id)?);
    if p.0.archived {
        if row.has_archived_input {
            let mut input = primary
                .get_sealed_bounded::<entry_store::ArchivedInput>(
                    Table::Versions,
                    &entry_store::archived_key(&file, &id),
                    ORIGINAL_MAX_BYTES,
                )?
                .ok_or_else(|| invalid("Frozen archived original is missing"))?
                .0;
            if input.original_record.is_empty() {
                input.original_record = in_writer(tx, &p.0.selected_position)?
                    .record_body
                    .body()
                    .to_vec();
            }
            let version = entry_store::input_from_message(input, tx.crypto().version_file())?;
            if version.record.id != id || version.record.file != file {
                return Err(invalid("Frozen archived input identity differs"));
            }
            if !insert(tx, &from_version(primary, tx, version)?, p, max_bytes)? {
                return Ok(());
            }
            p.visited()?;
        }
        finish_version(p);
        return Ok(());
    }
    let (table, key) = entry_store::input_address(primary, &id, &row)?;
    if !super::super::original_input_scan::advance_combined(
        primary,
        table,
        &key,
        &id,
        p.0.input_bytes
            .as_mut()
            .ok_or_else(|| invalid("Missing merge raw scan"))?,
        p.0.input_version
            .as_mut()
            .ok_or_else(|| invalid("Missing merge semantic scan"))?,
        scan_budget,
    )? {
        return Ok(());
    }
    let state =
        p.0.input_version
            .as_ref()
            .ok_or_else(|| invalid("Missing completed semantic scan"))?;
    let span = state
        .original_record
        .as_ref()
        .ok_or_else(|| invalid("Missing merged original record range"))?;
    let length_bytes = usize::try_from(span.length_bytes).map_err(db_error)?;
    if length_bytes
        .checked_add(CONTROL_RESERVE_BYTES)
        .is_none_or(|n| n > max_bytes)
        || length_bytes > ORIGINAL_MAX_BYTES
    {
        return Err(invalid(
            "Complete retained original cannot fit captured merge budget",
        ));
    }
    if !copy_budget.can_copy_original(length_bytes) {
        return Ok(());
    }
    let mut reader =
        SourceReader::open(primary, table, &key, &state.source_fingerprint, copy_budget)?
            .ok_or_else(|| invalid("Merge original copy allowance is unavailable"))?;
    let mut body = Vec::with_capacity(length_bytes);
    while body.len() < length_bytes {
        let length = (length_bytes - body.len()).min(LOCAL_VALUE_PAGE_BYTES);
        let bytes = reader
            .read(span.offset_bytes + body.len() as u64, length)?
            .ok_or_else(|| invalid("Merge original copy allowance was exhausted"))?;
        body.extend_from_slice(&bytes);
    }
    let original_record_body = HashedBytes::new(body);
    let device = DeviceId(crate::core::helpers::try_bytes_into(
        &state.author_identity,
    )?);
    let IndexRecord::Version(record) = crate::core::wire::records::decode_record_with_file(
        &original_record_body,
        device,
        primary.crypto().version_file(),
        &crate::core::storage::manifest_pages::TxPages(primary),
    )?
    else {
        return Err(invalid("Merged retained input is not a version"));
    };
    if record.id != id || record.file != file {
        return Err(invalid("Merged retained input identity differs"));
    }
    let version = StoredVersion {
        record,
        original_record_body,
        device,
        seq: state.sequence,
        ordinal: state.ordinal,
        epoch: KeyEpoch(crate::core::helpers::try_bytes_into(&state.epoch_identity)?),
        time_ms: state.time_epoch_ms,
    };
    if returning == Some(device) && primary.segment_hash(&device, version.seq)?.is_none() {
        let key = [
            version.seq.to_be_bytes().as_slice(),
            version.ordinal.to_be_bytes().as_slice(),
        ]
        .concat();
        let journal = primary
            .get_sealed::<pb::LocalReturnJournalEntry>(Table::ReturnJournal, &key)?
            .ok_or_else(|| invalid("Unsigned source is absent from the staged return journal"))?;
        if journal.phase != 0
            || journal.committed_epoch_ms != version.time_ms
            || journal.original_record != version.original_record_body.body()
            || row.has_archived_input
        {
            return Err(invalid(
                "Unsigned source differs from the staged return journal",
            ));
        }
        p.visited()?;
        finish_version(p);
        return Ok(());
    }
    let item = from_version(primary, tx, version)?;
    if !insert(tx, &item, p, max_bytes)? {
        return Ok(());
    }
    p.visited()?;
    p.0.selected_position = item.key();
    if row.has_archived_input {
        p.0.archived = true;
    } else {
        finish_version(p);
    }
    Ok(())
}
fn event_step(
    primary: &ReadTx<'_>,
    tx: &WriteTx<'_>,
    p: &mut Progress,
    table: Table,
    max_bytes: usize,
) -> Result<()> {
    let Some(key) = next(primary, table, p.0.after_key.as_deref().unwrap_or_default())? else {
        p.next_phase();
        return Ok(());
    };
    let event = primary
        .get_sealed_bounded::<crate::core::index::apply::IndexEvent>(
            table,
            &key,
            ORIGINAL_MAX_BYTES,
        )?
        .ok_or_else(|| invalid("Frozen non-version original is missing"))?;
    event.validate_original()?;
    if event.key() != key {
        return Err(invalid("Frozen event position differs"));
    }
    let applies = eligible(primary, event.device, event.seq)?;
    if let Some(meta) = tx.segment_meta(&event.device, event.seq)? {
        let item = Original {
            source: SegmentRef {
                device: event.device,
                seq: event.seq,
                hash: meta.hash,
            },
            ordinal: event.ordinal,
            epoch: meta.epoch,
            time_ms: event.time_ms,
            record_body: event.record_body,
            eligible: eligible(tx, event.device, event.seq)?,
        };
        if !insert(tx, &item, p, max_bytes)? {
            return Ok(());
        }
    } else if applies {
        return Err(invalid("Applied frozen event source metadata is missing"));
    }
    p.visited()?;
    p.0.after_key = Some(key);
    Ok(())
}
fn own_step(
    primary: &ReadTx<'_>,
    tx: &WriteTx<'_>,
    own: DeviceId,
    p: &mut Progress,
    max_bytes: usize,
) -> Result<()> {
    let Some(key) = next(
        primary,
        Table::UnpublishedVersions,
        p.0.after_key.as_deref().unwrap_or_default(),
    )?
    else {
        p.next_phase();
        return Ok(());
    };
    if key.len() == 8 {
        let count = primary
            .get_sealed::<u64>(Table::UnpublishedVersions, &key)?
            .ok_or_else(|| invalid("Frozen own source count is missing"))?;
        if count > super::super::unpublished::SOURCE_RECORD_MAX_COUNT as u64 {
            return Err(invalid("Frozen own source count exceeds its bound"));
        }
    } else {
        if key.len() != 12 {
            return Err(invalid("Frozen own input position differs"));
        }
        let input = super::super::unpublished::frozen_original(primary, own, &key)?;
        if !insert(tx, &from_version(primary, tx, input)?, p, max_bytes)? {
            return Ok(());
        }
        super::super::unpublished::rebind_replayed_source(primary, tx, &key)?;
    }
    p.visited()?;
    p.0.after_key = Some(key);
    Ok(())
}
fn container_step(
    primary: &ReadTx<'_>,
    tx: &WriteTx<'_>,
    p: &mut Progress,
    options: Options,
    decode: impl Fn(&[u8]) -> Result<Segment>,
    verify: impl Fn(&Segment, u32) -> Result<()>,
) -> Result<()> {
    const TABLES: [Table; 3] = [
        Table::Segments,
        Table::BootstrapSources,
        Table::AuthoritySegments,
    ];
    let table = *TABLES
        .get(p.0.container_table_index as usize)
        .ok_or_else(|| invalid("Unknown frozen container registry position"))?;
    if p.0.pending_key.is_empty() {
        let Some(key) = next(primary, table, p.0.after_key.as_deref().unwrap_or_default())? else {
            p.0.container_table_index += 1;
            p.0.after_key = None;
            if p.0.container_table_index as usize == TABLES.len() {
                p.next_phase();
            }
            return Ok(());
        };
        p.0.pending_key = key;
        p.0.next_ordinal = 0;
    }
    let bytes = primary
        .get_plain::<Vec<u8>>(table, &p.0.pending_key)?
        .ok_or_else(|| invalid("Frozen signed container is missing"))?;
    if bytes.len() > crate::core::index::segment::MAX_SEGMENT_BYTES {
        return Err(invalid("Frozen container exceeds its signed bound"));
    }
    let source = decode(&bytes)?;
    let reference = SegmentRef {
        device: source.device,
        seq: source.seq,
        hash: crate::core::index::segment::segment_hash(&bytes),
    };
    if segment_key(&source.device, source.seq).as_slice() != p.0.pending_key {
        return Err(invalid("Frozen signed original position differs"));
    }
    let meta = match tx.segment_meta(&source.device, source.seq)? {
        Some(meta) if meta.len != 0 => meta,
        retained
            if table != Table::Segments
                && super::super::anchor_archive::covers_compacted_position(tx, reference)? =>
        {
            // This is an exact independently decoded archive carrier. Its
            // metadata comes from the original bytes, not a retained stamp.
            let meta = crate::core::storage::metadata_store::SegmentMeta {
                format: source.format,
                epoch: source.epoch,
                prev: source.prev,
                hash: reference.hash,
                len: bytes.len() as u64,
                time_ms: source.time_ms,
                deps: source.causality.listed.clone(),
                batch: source.batch,
            };
            if retained.is_some_and(|old| {
                old != (crate::core::storage::metadata_store::SegmentMeta {
                    len: 0,
                    ..meta.clone()
                })
            }) {
                return Err(invalid(
                    "Signed archive carrier conflicts with retained source facts",
                ));
            }
            tx.put_plain(Table::SegmentMeta, &p.0.pending_key, &meta)?;
            super::super::source_clocks::record_verified(tx, &source, reference.hash)?;
            meta
        }
        _ => {
            if table == Table::Segments || eligible(primary, source.device, source.seq)? {
                return Err(invalid("Frozen ordinary signed source metadata is missing"));
            }
            // Sparse permission knowledge remains in its original permanent archives.
            p.0.after_key = Some(std::mem::take(&mut p.0.pending_key));
            p.0.next_ordinal = 0;
            return Ok(());
        }
    };
    if let Some((descriptor, _)) =
        super::super::checkpoint_sources::read_if_retained(tx, reference)?
    {
        descriptor.check_original(&source, reference.hash, bytes.len() as u64)?;
    }
    if segment_key(&source.device, source.seq).as_slice() != p.0.pending_key
        || meta.hash != reference.hash
        || meta.epoch != source.epoch
        || meta.prev != source.prev
        || meta.len != bytes.len() as u64
        || meta.format != source.format
        || meta.time_ms != source.time_ms
        || meta.deps != source.causality.listed
        || meta.batch != source.batch
        || super::super::source_clocks::base_context(tx, reference)? != source.causality.base
        || {
            let (past, authority) =
                super::super::source_clocks::complete(tx, &source, reference.hash)?;
            super::super::source_clocks::read(tx, reference)? != past
                || super::super::source_clocks::authority_context(tx, reference)? != authority
        }
    {
        return Err(invalid(
            "Frozen signed original differs from retained source facts",
        ));
    }
    if p.0.next_ordinal as usize > source.records.len() {
        return Err(invalid(
            "Frozen signed original cursor exceeds its record count",
        ));
    }
    for _ in 0..options.step_max_count {
        if p.0.next_ordinal as usize == source.records.len() {
            p.0.after_key = Some(std::mem::take(&mut p.0.pending_key));
            p.0.next_ordinal = 0;
            return Ok(());
        }
        let ordinal = p.0.next_ordinal;
        verify(&source, ordinal)?;
        let item = Original {
            source: reference,
            ordinal,
            epoch: source.epoch,
            time_ms: source.record_commit(ordinal as usize)?.commit_time_ms,
            record_body: source.record_body(ordinal as usize)?.clone(),
            eligible: eligible(tx, source.device, source.seq)?,
        };
        if !insert(tx, &item, p, options.step_max_bytes)? {
            return Ok(());
        }
        p.visited()?;
        p.0.next_ordinal += 1;
        if p.0.next_ordinal as usize == source.records.len() {
            p.0.after_key = Some(std::mem::take(&mut p.0.pending_key));
            p.0.next_ordinal = 0;
            break;
        }
    }
    Ok(())
}

fn retained_step(
    primary: &ReadTx<'_>,
    tx: &WriteTx<'_>,
    p: &mut Progress,
    maximum: usize,
) -> Result<()> {
    if !primary.table_exists(Table::CheckpointMergedOriginals)? {
        if primary
            .get_raw(Table::CompactionJournal, b"checkpoint-activation-tables/v1")?
            .is_some()
        {
            return Err(invalid("Committed active original root is missing"));
        }
        p.next_phase();
        return Ok(());
    }
    let start =
        p.0.after_key
            .as_ref()
            .map_or_else(Vec::new, |key| [key.as_slice(), &[0]].concat());
    let Some((key, value)) = primary.first_raw_bounded(
        Table::CheckpointMergedOriginals,
        &start,
        None,
        44,
        LOCAL_VALUE_PAGE_BYTES + 128,
    )?
    else {
        p.next_phase();
        return Ok(());
    };
    let mut original = super::open(primary, &key, &value)?;
    original.check_source(primary)?;
    original.eligible = eligible(tx, original.source.device, original.source.seq)?;
    if !insert(tx, &original, p, maximum)? {
        return Ok(());
    }
    p.visited()?;
    p.0.after_key = Some(key);
    Ok(())
}
