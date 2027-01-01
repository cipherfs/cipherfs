//! Original own publication sources, accepted protection and exact acknowledgement.
use super::{
    entry_store,
    metadata_store::{StoredVersion, Table, TxRead, WriteTx},
};
use crate::core::{
    Error, Result,
    index::{DeviceId, IndexRecord, Segment, SegmentRef, VersionId},
    wire::{WireValue, metadata_generated as pb},
};
use prost::Message;
use std::collections::{BTreeMap, BTreeSet};

// Every record carries a 16-byte operation identity in its bounded payload.
pub(in crate::core) const SOURCE_RECORD_MAX_COUNT: usize =
    super::pending::MAX_PAYLOAD_BYTES as usize / 16;
const PROTECTION_PAGE_ENTRY_COUNT: usize = 512;
pub(in crate::core) mod activation;
mod state;
pub(super) use state::hint as activation_hint;
#[cfg(all(test, feature = "work-metrics"))]
pub(in crate::core) use state::refresh_state_for_test;
pub(in crate::core) use state::{PREFIX as STATE_PREFIX, check_reset, rebind_replayed_source};
pub(in crate::core) use state::{deactivate_original, read_source_state};

struct Source {
    version: StoredVersion,
    protected: bool,
}
impl WireValue for Source {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(pb::LocalUnpublishedVersion {
            input: Some(entry_store::input_message(&self.version)?),
            protected: self.protected,
        }
        .encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        Self::decode_wire_with_file(bytes, crate::core::wire::VersionFile::Missing)
    }
    fn decode_wire_with_file(
        bytes: &[u8],
        file: crate::core::wire::VersionFile<'_>,
    ) -> Result<Self> {
        let value: pb::LocalUnpublishedVersion = crate::core::wire::decode_message(bytes)?;
        Ok(Self {
            version: entry_store::input_from_message(
                crate::core::wire::required(value.input, "own unpublished input")?,
                file,
            )?,
            protected: value.protected,
        })
    }
}
const POOL_REFERENCE: &[u8] = b"\0own-pool/v1";
const POOL_REFERENCE_DOMAIN: &str = "unpublished-pool-reference/v1";

pub(in crate::core) fn original_address(
    tx: &impl TxRead,
    position: &[u8],
) -> Result<(Table, Vec<u8>)> {
    if tx
        .get_raw_prefix(Table::UnpublishedVersions, position, POOL_REFERENCE.len())?
        .as_deref()
        != Some(POOL_REFERENCE)
    {
        return Ok((Table::UnpublishedVersions, position.to_vec()));
    }
    let marker = tx
        .get_raw_bounded(Table::UnpublishedVersions, position, 128)?
        .ok_or_else(|| Error::Corrupted("Missing unpublished pool reference".into()))?;
    let key = decode_pool_reference(tx, position, &marker)?;
    Ok((Table::CheckpointMergedOriginals, key))
}

fn decode_pool_reference(tx: &impl TxRead, position: &[u8], marker: &[u8]) -> Result<Vec<u8>> {
    let sealed = marker
        .strip_prefix(POOL_REFERENCE)
        .filter(|_| marker.len() <= 128)
        .ok_or_else(|| Error::Corrupted("Invalid unpublished pool reference".into()))?;
    let key = tx.crypto().open(POOL_REFERENCE_DOMAIN, position, sealed)?;
    if key.len() != 44 || key.get(32..) != Some(position) {
        return Err(Error::Corrupted("Unpublished pool position differs".into()));
    }
    Ok(key.to_vec())
}

fn write_pool_reference(tx: &WriteTx<'_>, position: &[u8], key: &[u8]) -> Result<()> {
    let reference = tx.crypto().seal(POOL_REFERENCE_DOMAIN, position, key)?;
    tx.put_raw(
        Table::UnpublishedVersions,
        position,
        &[POOL_REFERENCE, &reference].concat(),
    )
}

fn read_source(tx: &impl TxRead, own: DeviceId, position: &[u8]) -> Result<Source> {
    let sealed = tx
        .get_raw_bounded(
            Table::UnpublishedVersions,
            position,
            super::local_value_pages::LOCAL_VALUE_PAGE_BYTES + 128,
        )?
        .ok_or_else(|| Error::Corrupted("Missing unpublished original".into()))?;
    read_source_row(tx, own, position, &sealed)
}

fn read_source_row(
    tx: &impl TxRead,
    own: DeviceId,
    position: &[u8],
    sealed: &[u8],
) -> Result<Source> {
    let source = if sealed.starts_with(POOL_REFERENCE) {
        let key = decode_pool_reference(tx, position, sealed)?;
        let original = super::checkpoint_merge::read_position(tx, &key)?
            .ok_or_else(|| Error::Corrupted("Missing pooled unpublished original".into()))?;
        original.check_source(tx)?;
        let IndexRecord::Version(record) = original.record(
            tx.crypto().version_file(),
            &crate::core::storage::manifest_pages::TxPages(tx),
        )?
        else {
            return Err(Error::Corrupted(
                "Pooled unpublished original is not a version".into(),
            ));
        };
        Source {
            version: StoredVersion {
                record,
                device: original.source.device,
                seq: original.source.seq,
                ordinal: original.ordinal,
                time_ms: original.time_ms,
                epoch: original.epoch,
                original_record_body: original.record_body,
            },
            protected: false,
        }
    } else {
        let bytes = super::local_value_pages::read_bounded(
            tx,
            Table::UnpublishedVersions,
            position,
            sealed,
            super::checkpoint_merge::ORIGINAL_MAX_BYTES,
        )?;
        Source::decode_wire_with_file(&bytes, tx.crypto().version_file())?
    };
    validate_source(tx, own, position, source)
}

/// Preserve an unpublished exact source when its pooled carrier is withdrawn.
pub(in crate::core) fn detach_pool_reference(tx: &WriteTx<'_>, key: &[u8]) -> Result<()> {
    let own = DeviceId(crate::core::helpers::try_bytes_into(
        key.get(..32)
            .ok_or_else(|| Error::Corrupted("Invalid pooled source key".into()))?,
    )?);
    let position = key
        .get(32..)
        .filter(|position| position.len() == 12)
        .ok_or_else(|| Error::Corrupted("Invalid pooled source position".into()))?;
    let (table, address) = original_address(tx, position)?;
    if table == Table::CheckpointMergedOriginals && address == key {
        let source = read_source(tx, own, position)?;
        let state = read_source_state(tx, position)?;
        // The authenticated pointer is a different frame from an inline value.
        // Remove it before the page writer probes the previous representation.
        tx.remove_raw(Table::UnpublishedVersions, position)?;
        tx.put_sealed(Table::UnpublishedVersions, position, &source)?;
        state::rebind(tx, position, state)?;
    }
    Ok(())
}

fn source_key(seq: u64, ordinal: u32) -> [u8; 12] {
    let mut key = [0; 12];
    key[..8].copy_from_slice(&seq.to_be_bytes());
    key[8..].copy_from_slice(&ordinal.to_be_bytes());
    key
}
fn protection_key(source: &StoredVersion) -> [u8; 44] {
    let mut key = [0; 44];
    key[..32].copy_from_slice(&source.record.id.0);
    key[32..].copy_from_slice(&source_key(source.seq, source.ordinal));
    key
}
fn validate_source(
    tx: &impl TxRead,
    own: DeviceId,
    key: &[u8],
    mut source: Source,
) -> Result<Source> {
    let version = &source.version;
    if version.device != own
        || version.seq == 0
        || version.ordinal as usize >= SOURCE_RECORD_MAX_COUNT
        || source_key(version.seq, version.ordinal) != key
    {
        return Err(Error::Corrupted(
            "Own unpublished source position mismatch".into(),
        ));
    }
    let state = read_source_state(tx, key)?;
    if state.version_id != version.record.id {
        return Err(Error::Corrupted(
            "Own state version differs from original".into(),
        ));
    }
    source.protected = state.protected;
    Ok(source)
}

pub(super) fn frozen_original(
    tx: &impl TxRead,
    own: DeviceId,
    key: &[u8],
) -> Result<StoredVersion> {
    let source = read_source(tx, own, key)?;
    if tx
        .get_sealed::<()>(
            Table::UnpublishedProtection,
            &protection_key(&source.version),
        )?
        .is_some()
        != source.protected
        || tx
            .get_plain::<()>(Table::Unpublished, &source.version.seq.to_be_bytes())?
            .is_none()
    {
        return Err(Error::Corrupted(
            "Frozen own original protection or marker differs".into(),
        ));
    }
    Ok(source.version)
}

fn sources(tx: &impl TxRead, own: DeviceId, seq: u64) -> Result<Vec<Source>> {
    let count = tx
        .get_sealed::<u64>(Table::UnpublishedVersions, &seq.to_be_bytes())?
        .filter(|n| *n <= SOURCE_RECORD_MAX_COUNT as u64)
        .ok_or_else(|| {
            Error::Corrupted("Own unpublished source count is missing or invalid".into())
        })?;
    let mut end = seq.to_be_bytes().to_vec();
    end.extend_from_slice(&[0xff; 5]);
    let rows = tx.range_raw(
        Table::UnpublishedVersions,
        &source_key(seq, 0),
        Some(&end),
        count as usize + 1,
    )?;
    if rows.len() as u64 != count {
        return Err(Error::Corrupted(
            "Own unpublished sources are incomplete".into(),
        ));
    }
    rows.into_iter()
        .map(|(key, sealed)| read_source_row(tx, own, &key, &sealed))
        .collect()
}

/// Register every own original after signing/applying its segment, including
/// currently inactive sources. No foreign import calls this writer.
pub(in crate::core) fn record_segment(
    tx: &WriteTx<'_>,
    own: DeviceId,
    segment: &Segment,
) -> Result<()> {
    if segment.device != own
        || segment.seq == 0
        || segment.records.len() > SOURCE_RECORD_MAX_COUNT
        || tx
            .get_plain::<()>(Table::Unpublished, &segment.seq.to_be_bytes())?
            .is_none()
    {
        return Err(Error::Corrupted("Invalid own unpublished segment".into()));
    }
    let mut originals = Vec::new();
    for (ordinal, record) in segment.records.iter().enumerate() {
        if let IndexRecord::Version(record) = record {
            originals.push(StoredVersion {
                record: record.clone(),
                device: own,
                seq: segment.seq,
                ordinal: ordinal as u32,
                time_ms: segment.record_commit(ordinal)?.commit_time_ms,
                epoch: segment.epoch,
                original_record_body: segment.record_body(ordinal)?.clone(),
            });
        }
    }
    if tx
        .get_raw(Table::UnpublishedVersions, &segment.seq.to_be_bytes())?
        .is_some()
    {
        let old = sources(tx, own, segment.seq)?;
        if old.len() != originals.len() || old.iter().zip(&originals).any(|(a, b)| a.version != *b)
        {
            return Err(Error::Corrupted("Own unpublished source changed".into()));
        }
        return Ok(());
    }
    for original in &originals {
        original.validate_original()?;
    }
    let has_pool = tx.table_exists(Table::CheckpointMergedOriginals)?;
    let accepted = if originals.is_empty() {
        BTreeSet::new()
    } else {
        tx.seg_versions(&own, segment.seq)?.into_iter().collect()
    };
    let applied_source = if !accepted.is_empty()
        && tx
            .frontier(&own)?
            .is_some_and(|frontier| frontier.applied_seq >= segment.seq)
    {
        let meta = tx.segment_meta(&own, segment.seq)?.ok_or_else(|| {
            Error::Corrupted("Applied unpublished source metadata is missing".into())
        })?;
        if meta.epoch != segment.epoch || meta.time_ms != segment.time_ms {
            return Err(Error::Corrupted(
                "Applied unpublished source metadata differs".into(),
            ));
        }
        let source = SegmentRef {
            device: own,
            seq: segment.seq,
            hash: meta.hash,
        };
        if super::source_clocks::read(tx, source)?
            != super::source_clocks::complete(tx, &segment, meta.hash)?.0
        {
            return Err(Error::Corrupted(
                "Applied unpublished source clock differs".into(),
            ));
        }
        Some(source)
    } else {
        None
    };
    for version in &originals {
        let position = source_key(version.seq, version.ordinal);
        let key = [own.0.as_slice(), position.as_slice()].concat();
        let reference_pool =
            if has_pool && super::checkpoint_merge::inline_version_matches(tx, &key, version)? {
                true
            } else if let Some(source) =
                applied_source.filter(|_| accepted.contains(&version.record.id))
            {
                super::checkpoint_merge::insert_applied_own_version(tx, source, version)?
            } else {
                false
            };
        if reference_pool {
            write_pool_reference(tx, &position, &key)?;
        } else {
            tx.put_sealed(
                Table::UnpublishedVersions,
                &position,
                &Source {
                    version: version.clone(),
                    protected: false,
                },
            )?;
        }
        state::create(tx, &version)?;
    }
    tx.put_sealed(
        Table::UnpublishedVersions,
        &segment.seq.to_be_bytes(),
        &(originals.len() as u64),
    )
}

/// Batch parts register originals immediately, but activate only after their
/// complete atomic batch has populated accepted per-segment version identities.
pub(in crate::core) fn activate(tx: &WriteTx<'_>, own: DeviceId, seq: u64) -> Result<()> {
    if tx
        .get_plain::<()>(Table::Unpublished, &seq.to_be_bytes())?
        .is_none()
    {
        return Err(Error::Corrupted(
            "Own activation has no unpublished marker".into(),
        ));
    }
    let accepted: BTreeSet<_> = tx.seg_versions(&own, seq)?.into_iter().collect();
    let held_source = if accepted.is_empty() {
        None
    } else {
        tx.segment_meta(&own, seq)?
            .filter(|meta| meta.batch.is_some_and(|batch| batch.part < batch.of))
    };
    let held_source = if let Some(meta) = held_source {
        let reference = SegmentRef {
            device: own,
            seq,
            hash: meta.hash,
        };
        super::source_clocks::read(tx, reference)?;
        Some((reference, meta.epoch))
    } else {
        None
    };
    let mut rows = BTreeMap::new();
    let mut additions = Vec::new();
    for mut source in sources(tx, own, seq)? {
        let key = protection_key(&source.version);
        let exists = tx
            .get_sealed::<()>(Table::UnpublishedProtection, &key)?
            .is_some();
        if exists != source.protected {
            return Err(Error::Corrupted(
                "Own source protection disagrees with its original".into(),
            ));
        }
        if source.protected || !accepted.contains(&source.version.record.id) {
            continue;
        }
        if let Some((reference, epoch)) = held_source {
            let position = source_key(seq, source.version.ordinal);
            let (table, _) = original_address(tx, &position)?;
            if table == Table::UnpublishedVersions {
                if epoch != source.version.epoch {
                    return Err(Error::Corrupted(
                        "Applied batch source epoch differs".into(),
                    ));
                }
                if super::checkpoint_merge::insert_applied_own_version(
                    tx,
                    reference,
                    &source.version,
                )? {
                    let state = read_source_state(tx, &position)?;
                    let key = [own.0.as_slice(), position.as_slice()].concat();
                    write_pool_reference(tx, &position, &key)?;
                    state::rebind(tx, &position, state)?;
                }
            }
        }
        let id = source.version.record.id;
        if let std::collections::btree_map::Entry::Vacant(entry) = rows.entry(id) {
            entry.insert(
                entry_store::location(tx, &id)?
                    .filter(|row| row.active)
                    .ok_or_else(|| {
                        Error::Corrupted("Accepted own source has no active input".into())
                    })?,
            );
        }
        let row = rows
            .get_mut(&id)
            .ok_or_else(|| Error::Corrupted("Missing own source count plan".into()))?;
        row.unpublished_source_count = row
            .unpublished_source_count
            .checked_add(1)
            .ok_or_else(|| Error::Corrupted("Own unpublished protection count overflow".into()))?;
        source.protected = true;
        additions.push((key, source));
    }
    for (id, row) in rows {
        tx.put_sealed(Table::VersionIndex, &id.0, &row)?;
    }
    for (key, source) in additions {
        tx.put_sealed(Table::UnpublishedProtection, &key, &())?;
        state::set(
            tx,
            &source_key(seq, source.version.ordinal),
            source.version.record.id,
            true,
        )?;
    }
    Ok(())
}

pub(in crate::core) fn protects(
    tx: &impl TxRead,
    own: DeviceId,
    id: &VersionId,
    expected: u64,
) -> Result<bool> {
    let mut end = id.0.to_vec();
    end.extend_from_slice(&[0xff; 13]);
    let mut start = id.0.to_vec();
    let mut observed = 0u64;
    loop {
        let page = tx.range_raw(
            Table::UnpublishedProtection,
            &start,
            Some(&end),
            PROTECTION_PAGE_ENTRY_COUNT,
        )?;
        if page.is_empty() {
            break;
        }
        for (key, value) in &page {
            if key.len() != 44 || key[..32] != id.0 {
                return Err(Error::Corrupted("Invalid own protection key".into()));
            }
            tx.open_sealed::<()>(Table::UnpublishedProtection, key, value)?;
            let source = read_source(tx, own, &key[32..])?;
            if !source.protected
                || source.version.record.id != *id
                || tx
                    .get_plain::<()>(Table::Unpublished, &source.version.seq.to_be_bytes())?
                    .is_none()
            {
                return Err(Error::Corrupted(
                    "Own protection source is not unpublished".into(),
                ));
            }
            if tx
                .get_sealed::<u64>(
                    Table::UnpublishedVersions,
                    &source.version.seq.to_be_bytes(),
                )?
                .is_none_or(|count| count == 0 || count > SOURCE_RECORD_MAX_COUNT as u64)
            {
                return Err(Error::Corrupted(
                    "Own protection source count is missing or invalid".into(),
                ));
            }
            observed = observed
                .checked_add(1)
                .ok_or_else(|| Error::Corrupted("Own protection count overflow".into()))?;
        }
        start = page
            .last()
            .ok_or_else(|| Error::Corrupted("Missing own protection page end".into()))?
            .0
            .clone();
        start.push(0);
        if page.len() < PROTECTION_PAGE_ENTRY_COUNT {
            break;
        }
    }
    if expected != observed {
        return Err(Error::Corrupted(
            "Own unpublished protections are incomplete".into(),
        ));
    }
    Ok(observed > 0)
}

pub(super) fn validate_scan(cursor: &pb::LocalRetirementUnpublishedScan) -> Result<()> {
    if cursor.processed_source_count > cursor.source_count
        || (cursor.processed_source_count == 0) != cursor.last_source.is_empty()
        || (!cursor.last_source.is_empty() && cursor.last_source.len() != 12)
    {
        return Err(Error::Corrupted(
            "Invalid unpublished protection cursor".into(),
        ));
    }
    if !cursor.last_source.is_empty()
        && (cursor.last_source[..8] == [0; 8]
            || u32::from_be_bytes(crate::core::helpers::try_bytes_into(
                &cursor.last_source[8..],
            )?) as usize
                >= SOURCE_RECORD_MAX_COUNT)
    {
        return Err(Error::Corrupted(
            "Invalid unpublished cursor position".into(),
        ));
    }
    if cursor.current_source.is_empty() != cursor.input.is_none()
        || (!cursor.current_source.is_empty()
            && (cursor.current_source.len() != 12
                || cursor.processed_source_count >= cursor.source_count
                || (!cursor.last_source.is_empty() && cursor.current_source <= cursor.last_source)))
    {
        return Err(Error::Corrupted(
            "Invalid pending own protection source".into(),
        ));
    }
    if let Some(input) = &cursor.input {
        if cursor.current_source[..8] == [0; 8]
            || u32::from_be_bytes(crate::core::helpers::try_bytes_into(
                &cursor.current_source[8..],
            )?) as usize
                >= SOURCE_RECORD_MAX_COUNT
        {
            return Err(Error::Corrupted(
                "Invalid pending own source position".into(),
            ));
        }
        super::own_input::validate(input)?;
    }
    Ok(())
}

/// Validate each original pair under the shared source and byte allowances.
pub(super) fn advance_protection_bounded(
    tx: &impl TxRead,
    own: DeviceId,
    id: &VersionId,
    cursor: &mut pb::LocalRetirementUnpublishedScan,
    remaining: &mut usize,
    input_remaining: &mut usize,
    bytes: &mut super::local_value_pages::ByteBudget,
) -> Result<bool> {
    validate_scan(cursor)?;
    let mut next = cursor.clone();
    let complete =
        advance_protection_inner(tx, own, id, &mut next, remaining, input_remaining, bytes)?;
    validate_scan(&next)?;
    *cursor = next;
    Ok(complete)
}

fn advance_pending(
    tx: &impl TxRead,
    own: DeviceId,
    id: &VersionId,
    cursor: &mut pb::LocalRetirementUnpublishedScan,
    input_remaining: &mut usize,
    bytes: &mut super::local_value_pages::ByteBudget,
) -> Result<bool> {
    let mut key = id.0.to_vec();
    key.extend_from_slice(&cursor.current_source);
    if tx
        .get_sealed::<()>(Table::UnpublishedProtection, &key)?
        .is_none()
    {
        return Err(Error::Corrupted(
            "Pending own protection reverse row is missing".into(),
        ));
    }
    let input = cursor
        .input
        .as_mut()
        .ok_or_else(|| Error::Corrupted("Missing own input cursor".into()))?;
    if !super::own_input::advance(
        tx,
        own,
        id,
        &cursor.current_source,
        input,
        input_remaining,
        bytes,
    )? {
        return Ok(false);
    }
    cursor.processed_source_count = cursor
        .processed_source_count
        .checked_add(1)
        .filter(|n| *n <= cursor.source_count)
        .ok_or_else(|| Error::Corrupted("Own unpublished protections are incomplete".into()))?;
    cursor.last_source = std::mem::take(&mut cursor.current_source);
    cursor.input = None;
    Ok(true)
}

fn advance_protection_inner(
    tx: &impl TxRead,
    own: DeviceId,
    id: &VersionId,
    cursor: &mut pb::LocalRetirementUnpublishedScan,
    remaining: &mut usize,
    input_remaining: &mut usize,
    bytes: &mut super::local_value_pages::ByteBudget,
) -> Result<bool> {
    let mut end = id.0.to_vec();
    end.extend_from_slice(&[0xff; 13]);
    if !cursor.last_source.is_empty() {
        let mut key = id.0.to_vec();
        key.extend_from_slice(&cursor.last_source);
        if tx
            .get_sealed::<()>(Table::UnpublishedProtection, &key)?
            .is_none()
        {
            return Err(Error::Corrupted(
                "Unpublished protection cursor source is missing".into(),
            ));
        }
    }
    if !cursor.current_source.is_empty() {
        if *remaining == 0 {
            return Ok(false);
        }
        *remaining -= 1;
        if !advance_pending(tx, own, id, cursor, input_remaining, bytes)? {
            return Ok(false);
        }
    }
    loop {
        let mut start = id.0.to_vec();
        if !cursor.last_source.is_empty() {
            start.extend_from_slice(&cursor.last_source);
            start.push(0);
        }
        if cursor.processed_source_count == cursor.source_count {
            if !tx
                .range_raw(Table::UnpublishedProtection, &start, Some(&end), 1)?
                .is_empty()
            {
                return Err(Error::Corrupted(
                    "Own unpublished protections are incomplete".into(),
                ));
            }
            return Ok(true);
        }
        if *remaining == 0 {
            return Ok(false);
        }
        let limit = PROTECTION_PAGE_ENTRY_COUNT.min(*remaining);
        let page = tx.range_raw(Table::UnpublishedProtection, &start, Some(&end), limit)?;
        *remaining -= page.len();
        for (key, value) in &page {
            if key.len() != 44 || key[..32] != id.0 {
                return Err(Error::Corrupted("Invalid own protection key".into()));
            }
            tx.open_sealed::<()>(Table::UnpublishedProtection, key, value)?;
            cursor.current_source = key[32..].to_vec();
            cursor.input = Some(Default::default());
            if !advance_pending(tx, own, id, cursor, input_remaining, bytes)? {
                return Ok(false);
            }
        }
        if page.len() < limit && cursor.processed_source_count != cursor.source_count {
            return Err(Error::Corrupted(
                "Own unpublished protections are incomplete".into(),
            ));
        }
    }
}

pub(in crate::core) fn acknowledge(
    tx: &WriteTx<'_>,
    own: DeviceId,
    seq: u64,
) -> Result<BTreeSet<VersionId>> {
    if tx
        .get_plain::<()>(Table::Unpublished, &seq.to_be_bytes())?
        .is_none()
    {
        return Err(Error::Corrupted(
            "Own acknowledgement has no unpublished marker".into(),
        ));
    }
    let originals = sources(tx, own, seq)?;
    let mut changed = BTreeSet::new();
    let mut rows = BTreeMap::new();
    for source in &originals {
        let key = protection_key(&source.version);
        let exists = tx
            .get_sealed::<()>(Table::UnpublishedProtection, &key)?
            .is_some();
        if exists != source.protected {
            return Err(Error::Corrupted(
                "Acknowledged own source protection is incomplete".into(),
            ));
        }
        if !source.protected {
            continue;
        }
        changed.insert(source.version.record.id);
        changed.extend(source.version.record.parents.iter().copied());
        let id = source.version.record.id;
        if let std::collections::btree_map::Entry::Vacant(entry) = rows.entry(id) {
            entry.insert(
                entry_store::location(tx, &id)?
                    .ok_or_else(|| Error::Corrupted("Own source location missing".into()))?,
            );
        }
        let row = rows
            .get_mut(&id)
            .ok_or_else(|| Error::Corrupted("Missing acknowledgement count plan".into()))?;
        row.unpublished_source_count = row
            .unpublished_source_count
            .checked_sub(1)
            .ok_or_else(|| Error::Corrupted("Own unpublished protection count underflow".into()))?;
    }
    for (id, row) in rows {
        tx.put_sealed(Table::VersionIndex, &id.0, &row)?;
    }
    compact_confirmed_versions(tx, own, seq, &originals)?;
    for source in originals {
        let position = source_key(seq, source.version.ordinal);
        let address = source
            .protected
            .then(|| original_address(tx, &position))
            .transpose()?;
        // Release the unpublished original before compacting its carrier.
        // A live reference requires the carrier to retain a streamable body.
        state::remove(tx, &position)?;
        tx.remove_raw(Table::UnpublishedVersions, &position)?;
        if let Some((table, pool_key)) = address {
            if table == Table::CheckpointMergedOriginals {
                entry_store::compact_acknowledged_body(tx, &source.version, &pool_key)?;
                super::source_index::drop_confirmed_version_hint(tx, &source.version, &pool_key)?;
            }
            tx.remove_raw(
                Table::UnpublishedProtection,
                &protection_key(&source.version),
            )?;
        }
    }
    tx.remove_raw(Table::UnpublishedVersions, &seq.to_be_bytes())?;
    tx.remove_raw(Table::Unpublished, &seq.to_be_bytes())?;
    for id in &changed {
        super::policy_candidates::touch_version(tx, *id)?;
    }
    Ok(changed)
}

pub(super) const NATIVE_VERSION_REFERENCE: &[u8] = b"\0native/v1";
const NATIVE_VERSION_REFERENCE_DOMAIN: &str = "segment-native-version-pool/v1";

fn compact_confirmed_versions(
    tx: &WriteTx<'_>,
    own: DeviceId,
    seq: u64,
    originals: &[Source],
) -> Result<()> {
    use super::metadata_store::{POOLED_SEGMENT_VERSIONS, segment_key};

    let position = segment_key(&own, seq);
    let Some(raw) = tx.get_raw_bounded(
        Table::SegVersions,
        &position,
        SOURCE_RECORD_MAX_COUNT * 40 + 128,
    )?
    else {
        return Ok(());
    };
    if raw.starts_with(POOLED_SEGMENT_VERSIONS) || raw.len() <= 160 {
        return Ok(());
    }
    let accepted = Vec::<VersionId>::decode_wire(&raw)?;
    let protected = originals.iter().filter(|source| source.protected);
    if !protected
        .clone()
        .map(|source| source.version.record.id)
        .eq(accepted.iter().copied())
    {
        return Ok(());
    }
    let mut commitment = blake3::hash(&accepted.encode_wire()?).as_bytes().to_vec();
    for source in protected {
        let (table, _) = original_address(tx, &source_key(seq, source.version.ordinal))?;
        if table != Table::CheckpointMergedOriginals {
            return Ok(());
        }
        let ordinal = u16::try_from(source.version.ordinal)
            .map_err(|_| Error::Corrupted("Confirmed version ordinal exceeds its bound".into()))?;
        commitment.extend_from_slice(&ordinal.to_be_bytes());
    }
    let sealed = tx
        .crypto()
        .seal(NATIVE_VERSION_REFERENCE_DOMAIN, &position, &commitment)?;
    let reference = [POOLED_SEGMENT_VERSIONS, NATIVE_VERSION_REFERENCE, &sealed].concat();
    if reference.len() < raw.len() {
        tx.put_raw(Table::SegVersions, &position, &reference)?;
    }
    Ok(())
}

pub(super) fn confirmed_versions_from_pool(
    tx: &impl TxRead,
    position: &[u8; 40],
    reference: &[u8],
) -> Result<Vec<VersionId>> {
    let invalid = || Error::Corrupted("Confirmed segment version pool differs".into());
    let plain = tx
        .crypto()
        .open(NATIVE_VERSION_REFERENCE_DOMAIN, position, reference)?;
    let (digest, ordinals) = plain.split_at_checked(32).ok_or_else(invalid)?;
    if ordinals.len() > SOURCE_RECORD_MAX_COUNT * 2
        || ordinals.is_empty()
        || !ordinals.len().is_multiple_of(2)
    {
        return Err(invalid());
    }
    let ordinals = ordinals
        .chunks_exact(2)
        .map(|ordinal| u16::from_be_bytes([ordinal[0], ordinal[1]]))
        .collect::<Vec<_>>();
    if ordinals.windows(2).any(|pair| pair[0] >= pair[1])
        || usize::from(*ordinals.last().ok_or_else(invalid)?) >= SOURCE_RECORD_MAX_COUNT
    {
        return Err(invalid());
    }
    let mut ids = Vec::with_capacity(ordinals.len());
    let mut checked_source = None;
    let end = crate::core::helpers::prefix_end(position);
    tx.visit_raw_while(
        Table::CheckpointMergedOriginals,
        position,
        Some(&end),
        |key, sealed| {
            let ordinal = u32::from_be_bytes(crate::core::helpers::try_bytes_into(
                key.get(40..).ok_or_else(invalid)?,
            )?);
            let expected = u32::from(ordinals[ids.len()]);
            if ordinal < expected {
                return Ok(true);
            }
            if ordinal != expected {
                return Err(invalid());
            }
            let original = super::checkpoint_merge::reader::read(tx, key, sealed)?;
            let context = (original.source, original.epoch);
            if let Some(previous) = checked_source {
                if context != previous {
                    return Err(invalid());
                }
            } else {
                original.check_source(tx)?;
                checked_source = Some(context);
            }
            let IndexRecord::Version(record) = original.record(
                tx.crypto().version_file(),
                &crate::core::storage::manifest_pages::TxPages(tx),
            )?
            else {
                return Err(invalid());
            };
            ids.push(record.id);
            Ok(ids.len() < ordinals.len())
        },
    )?;
    if ids.len() != ordinals.len() {
        return Err(invalid());
    }
    if digest != blake3::hash(&ids.encode_wire()?).as_bytes() {
        return Err(invalid());
    }
    Ok(ids)
}

fn sequences(tx: &impl TxRead) -> Result<Vec<u64>> {
    tx.range_raw(Table::Unpublished, &[], None, usize::MAX)?
        .into_iter()
        .map(|(key, value)| {
            <()>::decode_wire(&value)?;
            Ok(u64::from_be_bytes(crate::core::helpers::try_bytes_into(
                &key,
            )?))
        })
        .collect()
}

/// Explicit authority reconstruction retains immutable originals and rederives
/// accepted ownership; it never reconstructs ownership from a selected carrier.
pub(in crate::core) fn originals(tx: &impl TxRead, own: DeviceId) -> Result<Vec<StoredVersion>> {
    let mut result = Vec::new();
    for seq in sequences(tx)? {
        result.extend(
            sources(tx, own, seq)?
                .into_iter()
                .map(|source| source.version),
        );
    }
    Ok(result)
}
pub(in crate::core) fn reset(tx: &WriteTx<'_>, own: DeviceId) -> Result<()> {
    for seq in sequences(tx)? {
        for source in sources(tx, own, seq)? {
            deactivate_original(tx, &source_key(seq, source.version.ordinal))?;
        }
    }
    tx.clear(Table::UnpublishedProtection)
}
pub(in crate::core) fn activate_all(tx: &WriteTx<'_>, own: DeviceId) -> Result<()> {
    for seq in sequences(tx)? {
        activate(tx, own, seq)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::index::{FileId, KeyEpoch, VaultId, VersionBody, VersionRecord};
    use crate::core::storage::metadata_store::MetadataStore;

    fn register(tx: &WriteTx<'_>, seq: u64, duplicate_count: usize) -> Result<StoredVersion> {
        let device = DeviceId([6; 32]);
        let record = VersionRecord::new(
            FileId([4; 16]),
            vec![],
            "owned".into(),
            VersionBody::FileTombstone,
        )?;
        let body =
            crate::core::index::encode_record_body(&IndexRecord::Version(record.clone()), device)?;
        let version = StoredVersion {
            record: record.clone(),
            device,
            seq,
            ordinal: 0,
            time_ms: 1,
            epoch: KeyEpoch([0; 32]),
            original_record_body: body.clone(),
        };
        // Canonical storage fixtures; shared signed admission is tested by vault cases.
        for ordinal in 0..duplicate_count {
            let mut input = version.clone();
            input.ordinal = ordinal as u32;
            tx.put_version(&input)?;
        }
        let segment = Segment {
            causality: Default::default(),
            format: crate::core::wire::LOCAL_MAX_FORMAT,
            vault_id: VaultId([3; 16]),
            device,
            seq,
            prev: None,
            epoch: KeyEpoch([0; 32]),
            time_ms: 1,
            batch: None,
            records: vec![IndexRecord::Version(record); duplicate_count],
            record_commits: Vec::new(),
            record_bodies: vec![body; duplicate_count],
        };
        tx.put_plain(Table::Unpublished, &seq.to_be_bytes(), &())?;
        tx.put_plain(
            Table::SegVersions,
            &crate::core::storage::metadata_store::segment_key(&device, seq),
            &vec![version.record.id],
        )?;
        record_segment(tx, device, &segment)?;
        Ok(version)
    }
    fn count(tx: &impl TxRead, id: &VersionId) -> Result<u64> {
        Ok(entry_store::location(tx, id)?
            .ok_or_else(|| Error::Corrupted("Fixture location missing".into()))?
            .unpublished_source_count)
    }

    #[test]
    fn own_sources_acknowledge_exact_occurrences_and_rollback_together() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut store = MetadataStore::create(directory.path().join("owned.redb"))?;
        store.unlock(&[7; 32], false)?;
        let tx = store.write()?;
        let version = register(&tx, 7, 2)?;
        activate(&tx, version.device, 7)?;
        activate(&tx, version.device, 7)?;
        assert_eq!(count(&tx, &version.record.id)?, 2);
        assert!(protects(&tx, version.device, &version.record.id, 2)?);
        tx.commit()?;
        {
            let tx = store.write()?;
            acknowledge(&tx, version.device, 7)?;
            assert_eq!(count(&tx, &version.record.id)?, 0);
            assert!(!protects(&tx, version.device, &version.record.id, 0)?);
            // Abort the full source/reverse/count/marker removal.
        }
        assert!(protects(
            &store.read()?,
            version.device,
            &version.record.id,
            2
        )?);
        let tx = store.write()?;
        let next = register(&tx, 8, 1)?;
        activate(&tx, next.device, 8)?;
        assert_eq!(count(&tx, &version.record.id)?, 3);
        acknowledge(&tx, version.device, 7)?;
        assert_eq!(count(&tx, &version.record.id)?, 1);
        assert!(protects(&tx, version.device, &version.record.id, 1)?);
        acknowledge(&tx, next.device, 8)?;
        assert_eq!(count(&tx, &version.record.id)?, 0);
        assert!(
            tx.range_raw(Table::UnpublishedVersions, &[], None, 1)?
                .is_empty()
        );
        assert!(
            tx.range_raw(Table::UnpublishedProtection, &[], None, 1)?
                .is_empty()
        );
        for seq in 9..=521 {
            let source = register(&tx, seq, 1)?;
            activate(&tx, source.device, seq)?;
        }
        assert_eq!(count(&tx, &version.record.id)?, 513);
        assert!(protects(&tx, version.device, &version.record.id, 513)?);
        acknowledge(&tx, version.device, 256)?;
        assert!(protects(&tx, version.device, &version.record.id, 512)?);
        let maximum = register(&tx, u64::MAX, 1)?;
        activate(&tx, maximum.device, u64::MAX)?;
        assert!(protects(&tx, version.device, &version.record.id, 513)?);
        acknowledge(&tx, maximum.device, u64::MAX)?;
        assert!(protects(&tx, version.device, &version.record.id, 512)?);
        tx.commit()?;
        Ok(())
    }

    #[test]
    fn own_source_corruption_and_overflow_cannot_partially_release_protection() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut store = MetadataStore::create(directory.path().join("owned.redb"))?;
        store.unlock(&[8; 32], false)?;
        let tx = store.write()?;
        let version = register(&tx, 7, 2)?;
        activate(&tx, version.device, 7)?;
        tx.put_sealed(
            Table::UnpublishedVersions,
            &7u64.to_be_bytes(),
            &((SOURCE_RECORD_MAX_COUNT + 1) as u64),
        )?;
        assert!(acknowledge(&tx, version.device, 7).is_err());
        assert_eq!(count(&tx, &version.record.id)?, 2);
        tx.put_sealed(Table::UnpublishedVersions, &7u64.to_be_bytes(), &2u64)?;
        let original = tx
            .get_raw(Table::UnpublishedVersions, &source_key(7, 0))?
            .unwrap();
        let mut forged = sources(&tx, version.device, 7)?.remove(0);
        forged.version.seq = 9;
        tx.put_sealed(Table::UnpublishedVersions, &source_key(7, 0), &forged)?;
        assert!(protects(&tx, version.device, &version.record.id, 2).is_err());
        tx.put_raw(Table::UnpublishedVersions, &source_key(7, 0), &original)?;
        let next = register(&tx, 8, 1)?;
        let mut row = entry_store::location(&tx, &version.record.id)?
            .ok_or_else(|| Error::Corrupted("Fixture location missing".into()))?;
        row.unpublished_source_count = u64::MAX;
        tx.put_sealed(Table::VersionIndex, &version.record.id.0, &row)?;
        assert!(activate(&tx, next.device, 8).is_err());
        assert!(!sources(&tx, next.device, 8)?[0].protected);
        assert!(
            tx.get_raw(Table::UnpublishedProtection, &protection_key(&next))?
                .is_none()
        );
        row.unpublished_source_count = 2;
        tx.put_sealed(Table::VersionIndex, &version.record.id.0, &row)?;
        tx.remove_raw(Table::UnpublishedProtection, &protection_key(&version))?;
        assert!(acknowledge(&tx, version.device, 7).is_err());
        assert_eq!(count(&tx, &version.record.id)?, 2);
        assert!(sources(&tx, version.device, 7)?.iter().all(|s| s.protected));
        let mut second = version.clone();
        second.ordinal = 1;
        assert!(
            tx.get_raw(Table::UnpublishedProtection, &protection_key(&second))?
                .is_some()
        );
        tx.commit()?; // Deliberately commit handled errors: other ownership stays intact.
        assert_eq!(count(&store.read()?, &version.record.id)?, 2);
        Ok(())
    }
}
