//! Complete, inactive original union for the streaming checkpoint materializer.
use super::kv::TableDef;
use super::local_value_pages;
use super::metadata_store::{POOLED_SEGMENT_VERSIONS, ReadTx, Table, TxRead, WriteTx, segment_key};
use crate::core::index::{DeviceId, IndexRecord, KeyEpoch, SegmentRef};
use crate::core::wire::{HashedBytes, WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;

mod collect;
pub(super) mod reader;
pub(in crate::core) use collect::{Options, collect_step};
pub(in crate::core) const PROGRESS: &[u8] = b"checkpoint-merge-progress/v1";
pub(in crate::core) const ORIGINALS: TableDef<'static> = super::metadata_store::ORIGINAL_POOL;
pub(in crate::core) const CONTROL_RESERVE_BYTES: usize = 40 * 1024;
pub(in crate::core) const ORIGINAL_MAX_BYTES: usize =
    crate::core::index::segment::MAX_SEGMENT_BYTES + 4096;
const ORIGINAL_READ_MAX_BYTES: usize = ORIGINAL_MAX_BYTES + 8192;
pub(in crate::core) const ADMITTED: i32 = pb::LocalCheckpointMergePhase::Admitted as i32;
pub(in crate::core) const VERSIONS: i32 = pb::LocalCheckpointMergePhase::Versions as i32;
pub(in crate::core) const EVENTS: i32 = pb::LocalCheckpointMergePhase::Events as i32;
pub(in crate::core) const AUTHORITY: i32 = pb::LocalCheckpointMergePhase::Authority as i32;
pub(in crate::core) const OWN: i32 = pb::LocalCheckpointMergePhase::Own as i32;
pub(in crate::core) const CONTAINERS: i32 = pb::LocalCheckpointMergePhase::Containers as i32;
pub(in crate::core) const ACTIVE_CARRIERS: i32 =
    pb::LocalCheckpointMergePhase::ActiveCarriers as i32;
pub(in crate::core) const COMPLETE: i32 = pb::LocalCheckpointMergePhase::Complete as i32;

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}
fn db_error(error: impl std::fmt::Display) -> Error {
    Error::DatabaseError(error.to_string())
}

pub(in crate::core) struct Original {
    pub(in crate::core) source: SegmentRef,
    pub(in crate::core) ordinal: u32,
    pub(in crate::core) epoch: KeyEpoch,
    pub(in crate::core) time_ms: u64,
    pub(in crate::core) record_body: HashedBytes,
    pub(in crate::core) eligible: bool,
}
impl Original {
    pub(super) fn from_contribution(
        tx: &(impl TxRead + ?Sized),
        item: &crate::core::index::checkpoint_inputs::ClassifiedContribution,
        ordinal: u32,
        eligible: bool,
        file: crate::core::wire::VersionFile<'_>,
        pages: &dyn crate::core::index::manifest::PageSource,
    ) -> Result<Self> {
        let retained = super::checkpoint_contributions::open_original(tx, item, file, pages)?;
        if retained.ordinal() != ordinal {
            return Err(invalid(
                "Merged original reference differs from its position",
            ));
        }
        Ok(Self {
            source: retained.source(),
            ordinal,
            epoch: retained.key_epoch(),
            time_ms: retained.commit().commit_time_ms,
            record_body: retained.original().clone(),
            eligible,
        })
    }

    pub(in crate::core) fn encoded_hash(&self) -> [u8; 32] {
        let mut prefix = vec![0x0a, 32];
        prefix.extend_from_slice(&self.source.hash);
        prefix.extend_from_slice(&[0x12, 32]);
        prefix.extend_from_slice(&self.epoch.0);
        prefix.push(0x1a);
        prost::encoding::encode_varint(self.record_body.body().len() as u64, &mut prefix);
        let suffix = pb::LocalCheckpointMergedOriginal {
            committed_epoch_ms: self.time_ms,
            eligible: self.eligible,
            ..Default::default()
        }
        .encode_to_vec();
        let mut hash = blake3::Hasher::new();
        hash.update(&prefix);
        hash.update(self.record_body.body());
        hash.update(&suffix);
        *hash.finalize().as_bytes()
    }
    pub(in crate::core) fn key(&self) -> Vec<u8> {
        [
            segment_key(&self.source.device, self.source.seq).as_slice(),
            &self.ordinal.to_be_bytes(),
        ]
        .concat()
    }
    pub(in crate::core) fn record(
        &self,
        file: crate::core::wire::VersionFile<'_>,
        pages: &dyn crate::core::index::manifest::PageSource,
    ) -> Result<IndexRecord> {
        crate::core::wire::records::decode_record_with_file(
            &self.record_body,
            self.source.device,
            file,
            pages,
        )
    }
    pub(in crate::core) fn check_source(&self, tx: &impl TxRead) -> Result<()> {
        let epoch = if let Some(meta) = tx.segment_meta(&self.source.device, self.source.seq)? {
            if meta.hash != self.source.hash {
                return Err(invalid("Merged original differs from its permanent source"));
            }
            Some(meta.epoch)
        } else {
            super::source_clocks::anchored_source(tx, self.source)?.map(|source| source.epoch)
        };
        if self.source.seq == 0
            || epoch != Some(self.epoch)
            || tx.segment_hash(&self.source.device, self.source.seq)? != Some(self.source.hash)
        {
            return Err(invalid("Merged original differs from its permanent source"));
        }
        super::source_clocks::read(tx, self.source)?;
        self.record(
            tx.crypto().version_file(),
            &crate::core::storage::manifest_pages::TxPages(tx),
        )?;
        Ok(())
    }
    fn encode(&self) -> Result<Vec<u8>> {
        let bytes = pb::LocalCheckpointMergedOriginal {
            source_hash: self.source.hash.to_vec(),
            key_epoch: self.epoch.0.to_vec(),
            record_body: self.record_body.body().to_vec(),
            committed_epoch_ms: self.time_ms,
            eligible: self.eligible,
            contribution_body_hash: Vec::new(),
        }
        .encode_to_vec();
        if bytes.len() > ORIGINAL_MAX_BYTES {
            return Err(invalid("Merged original exceeds the signed record bound"));
        }
        Ok(bytes)
    }
    pub(super) fn same_original(&self, other: &Self) -> bool {
        self.source == other.source
            && self.ordinal == other.ordinal
            && self.epoch == other.epoch
            && self.time_ms == other.time_ms
            && self.record_body == other.record_body
    }
}

pub(in crate::core) struct Progress(pub(in crate::core) pb::LocalCheckpointMergeProgress, usize);
impl WireValue for Progress {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        let p = &self.0;
        if p.after_key.as_ref().is_some_and(Vec::is_empty) {
            return Err(invalid("Empty optional checkpoint cursor"));
        }
        let after_valid = match p.phase {
            ADMITTED | EVENTS | AUTHORITY | ACTIVE_CARRIERS => {
                matches!(p.after_key.as_deref().unwrap_or_default().len(), 0 | 44)
            }
            VERSIONS => matches!(p.after_key.as_deref().unwrap_or_default().len(), 0 | 32),
            OWN => matches!(p.after_key.as_deref().unwrap_or_default().len(), 0 | 8 | 12),
            CONTAINERS => matches!(p.after_key.as_deref().unwrap_or_default().len(), 0 | 40),
            COMPLETE => p.after_key.is_none(),
            _ => false,
        };
        let pending_valid = match p.phase {
            VERSIONS => {
                matches!(p.pending_key.len(), 0 | 32)
                    && (p.pending_key.is_empty() == p.input_bytes.is_none())
            }
            CONTAINERS => matches!(p.pending_key.len(), 0 | 40),
            _ => p.pending_key.is_empty(),
        };
        if (p.phase == CONTAINERS && p.container_table_index >= 3)
            || (p.phase != CONTAINERS && p.container_table_index != 0)
            || !after_valid
            || !pending_valid
            || p.original_count > p.visited_input_count
            || (p.phase != CONTAINERS && p.next_ordinal != 0)
            || (p.archived != !p.selected_position.is_empty())
            || (p.archived
                && (p.input_bytes.as_ref().is_none_or(|raw| !raw.complete)
                    || p.input_version.as_ref().is_none_or(|scan| {
                        scan.phase != pb::LocalVersionScanPhase::Complete as i32
                    })))
        {
            return Err(invalid(
                "Original merge cursor does not match its source phase",
            ));
        }
        if pb::LocalCheckpointMergePhase::try_from(p.phase).is_err()
            || p.after_key.as_deref().unwrap_or_default().len() > 4096
            || p.pending_key.len() > 40
            || !matches!(p.selected_position.len(), 0 | 44)
            || ((p.input_bytes.is_some() || p.input_version.is_some() || p.archived)
                && p.phase != VERSIONS)
            || (p.input_bytes.is_some() != p.input_version.is_some())
            || (p.phase == COMPLETE && (p.after_key.is_some() || !p.pending_key.is_empty()))
        {
            return Err(invalid("Invalid original merge progress"));
        }
        if let Some(raw) = &p.input_bytes {
            super::local_value_pages::validate_scan(raw)?;
        }
        if let Some(scan) = &p.input_version {
            super::original_input_scan::validate(scan)?;
        }
        let bytes = p.encode_to_vec();
        if bytes.len() > 32 * 1024 {
            return Err(invalid("Original merge progress exceeds its bound"));
        }
        Ok(bytes)
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 32 * 1024 {
            return Err(invalid("Original merge progress exceeds its bound"));
        }
        let p: pb::LocalCheckpointMergeProgress = crate::core::wire::decode_message(bytes)?;
        let value = Self(p, 0);
        if value.encode_wire()? != bytes {
            return Err(invalid("Noncanonical original merge progress"));
        }
        Ok(value)
    }
}
impl Progress {
    pub(in crate::core) fn fresh() -> Self {
        Self(
            pb::LocalCheckpointMergeProgress {
                phase: ADMITTED,
                ..Default::default()
            },
            0,
        )
    }
    pub(in crate::core) fn next_phase(&mut self) {
        self.0.phase = match self.0.phase {
            ADMITTED => VERSIONS,
            VERSIONS => EVENTS,
            EVENTS => AUTHORITY,
            AUTHORITY => OWN,
            OWN => CONTAINERS,
            CONTAINERS => ACTIVE_CARRIERS,
            ACTIVE_CARRIERS => COMPLETE,
            _ => self.0.phase + 1,
        };
        self.0.after_key = None;
        self.0.pending_key.clear();
        self.0.archived = false;
        self.0.input_bytes = None;
        self.0.input_version = None;
        self.0.selected_position.clear();
        self.0.next_ordinal = 0;
        self.0.container_table_index = 0;
    }
    pub(in crate::core) fn visited(&mut self) -> Result<()> {
        self.0.visited_input_count = self
            .0
            .visited_input_count
            .checked_add(1)
            .ok_or_else(|| invalid("Original merge visit count overflow"))?;
        Ok(())
    }
}

pub(in crate::core) fn initialize(tx: &WriteTx<'_>) -> Result<()> {
    tx.initialize_original_carriers()
}
pub(in crate::core) fn count(tx: &ReadTx<'_>) -> Result<u64> {
    tx.row_count(Table::CheckpointMergedOriginals)
}
fn open(tx: &impl TxRead, key: &[u8], sealed: &[u8]) -> Result<Original> {
    if sealed.len() > local_value_pages::LOCAL_VALUE_PAGE_BYTES + 128 {
        return Err(invalid("Merged original ciphertext exceeds its bound"));
    }
    reader::read(tx, key, sealed)
}

pub(in crate::core) fn read_cost(
    tx: &(impl TxRead + ?Sized),
    key: &[u8],
    sealed: &[u8],
) -> Result<usize> {
    if key.len() != 44 {
        return Err(invalid("Invalid merged original point-read position"));
    }
    let mut cost =
        local_value_pages::physical_read_cost(tx, Table::CheckpointMergedOriginals, key, sealed)?;
    if let Some((file, _)) = reader::current_reference(tx, key, sealed)? {
        let root = tx
            .get_raw_bounded(
                Table::Entries,
                &file.0,
                local_value_pages::LOCAL_VALUE_PAGE_BYTES + 128,
            )?
            .ok_or_else(|| invalid("Current projection carrier is missing"))?;
        cost = cost
            .saturating_add(local_value_pages::physical_read_cost(
                tx,
                Table::Entries,
                &file.0,
                &root,
            )?)
            .saturating_add(super::entry_sources::MAX_READ_BYTES + 32);
    }
    if reader::inline_reference_candidate(tx, key, sealed)?
        .is_some_and(|plain| plain.starts_with(super::current_entry_ref::MERGED_ADMISSION))
    {
        cost = cost
            .saturating_add(super::checkpoint_pool_group::MAX_PHYSICAL_BYTES + 16)
            .saturating_add(super::checkpoint_contributions::current_body_read_bound(
                tx,
            )?)
            .saturating_add(super::checkpoint_contributions::descriptor_read_bytes(
                tx,
                &key[..40],
            )?);
    }
    if cost > ORIGINAL_READ_MAX_BYTES {
        return Err(invalid(
            "Merged original point-read charge exceeds its bound",
        ));
    }
    Ok(cost)
}

pub(super) fn compact_current_body(
    tx: &WriteTx<'_>,
    input: &super::metadata_store::StoredVersion,
    key: &[u8],
) -> Result<()> {
    // Own protection streams the original directly from its authenticated root.
    let (own_table, own_key) = super::unpublished::original_address(tx, &key[32..])?;
    if own_table == Table::CheckpointMergedOriginals && own_key == key {
        return Ok(());
    }
    let Some(entry) = tx.get_raw_bounded(
        Table::Entries,
        &input.record.file.0,
        local_value_pages::LOCAL_VALUE_PAGE_BYTES + 128,
    )?
    else {
        return Ok(());
    };
    let standalone = entry.len() > super::current_entry_ref::ENTRY_VALUE_MAX_BYTES
        || local_value_pages::is_page_root(&entry);
    let body_budget = super::checkpoint_contributions::shared_body_read_budget(tx, key)?;
    let budget = body_budget
        .unwrap_or(ORIGINAL_READ_MAX_BYTES)
        .saturating_sub(
            reader::CURRENT_REFERENCE_MAX_BYTES + super::entry_sources::MAX_READ_BYTES + 32,
        );
    if local_value_pages::physical_read_cost(tx, Table::Entries, &input.record.file.0, &entry)?
        > budget
        || !super::entry_store::open_entry(tx, &input.record.file, &entry, usize::MAX)?
            .is_some_and(|entry| entry.input == *input)
    {
        return Ok(());
    }
    let Some(original) = exact_inline_version(tx, key, input)? else {
        return Ok(());
    };
    let tag = if standalone || body_budget.is_some() {
        reader::STANDALONE_CURRENT_REFERENCE
    } else {
        reader::CURRENT_REFERENCE
    };
    let marker = [tag, &input.record.file.0, &original.encoded_hash()].concat();
    if tag == reader::CURRENT_REFERENCE {
        tx.remove_raw(Table::CheckpointMergedOriginals, key)?;
    }
    local_value_pages::write(tx, Table::CheckpointMergedOriginals, key, &marker)
}

pub(super) fn restore_current_body(
    tx: &WriteTx<'_>,
    input: &super::metadata_store::StoredVersion,
) -> Result<()> {
    if !tx.table_exists(Table::CheckpointMergedOriginals)? {
        return Ok(());
    }
    let key = [
        segment_key(&input.device, input.seq).as_slice(),
        &input.ordinal.to_be_bytes(),
    ]
    .concat();
    super::checkpoint_contributions::detach_current_body(
        tx,
        &crate::core::helpers::try_bytes_into(&key)?,
        input,
    )?;
    let Some(length) = tx.raw_value_length(
        Table::CheckpointMergedOriginals,
        &key,
        local_value_pages::LOCAL_VALUE_PAGE_BYTES + 128,
    )?
    else {
        return Ok(());
    };
    if length > super::checkpoint_pool_group::MAX_PHYSICAL_BYTES + 16 {
        return Ok(());
    }
    let sealed = tx
        .get_raw_bounded(
            Table::CheckpointMergedOriginals,
            &key,
            super::checkpoint_pool_group::MAX_PHYSICAL_BYTES + 16,
        )?
        .ok_or_else(|| invalid("Current projection reference disappeared"))?;
    let Some((file, digest)) = reader::current_reference(tx, &key, &sealed)? else {
        return Ok(());
    };
    if file != input.record.file {
        return Err(invalid("Current projection reference names another file"));
    }
    let original = reader::current_original(tx, input)?;
    if original.encoded_hash() != digest {
        return Err(invalid(
            "Current projection does not own the referenced original",
        ));
    }
    local_value_pages::write(
        tx,
        Table::CheckpointMergedOriginals,
        &key,
        &original.encode()?,
    )
}

pub(in crate::core) fn restore_current_bodies(tx: &WriteTx<'_>) -> Result<()> {
    if !tx.table_exists(Table::CheckpointMergedOriginals)? {
        return Ok(());
    }
    super::entry_store::visit(tx, |_, entry| restore_current_body(tx, &entry.input))
}

/// Active native original carriers preserve aliases independently of selected
/// version provenance. Before the first activation this optional root is absent.
pub(in crate::core) fn visit_retained(
    tx: &impl TxRead,
    mut visitor: impl FnMut(Original) -> Result<()>,
) -> Result<()> {
    if !tx.table_exists(Table::CheckpointMergedOriginals)? {
        if tx
            .get_raw(
                super::metadata_store::Table::CompactionJournal,
                b"checkpoint-activation-tables/v1",
            )?
            .is_some()
        {
            return Err(invalid("Committed active original root is missing"));
        }
        return Ok(());
    }
    tx.visit_raw(Table::CheckpointMergedOriginals, &[], None, |key, value| {
        let original = open(tx, key, value)?;
        original.check_source(tx)?;
        visitor(original)
    })
}
pub(super) fn contains_version_original(
    tx: &impl TxRead,
    version: &super::metadata_store::StoredVersion,
) -> Result<bool> {
    let source = segment_key(&version.device, version.seq);
    let key = [source.as_slice(), &version.ordinal.to_be_bytes()].concat();
    let merged = if tx.table_exists(Table::CheckpointMergedOriginals)? {
        tx.get_raw(Table::CheckpointMergedOriginals, &key)?
    } else {
        None
    };
    let original = if let Some(wire) = merged {
        open(tx, &key, &wire)?
    } else {
        // A retained contribution can carry the exact witness by itself.
        let Some(item) = super::checkpoint_contributions::original_of_kind_at(
            tx,
            crate::core::index::checkpoint::ContributionKind::Entries,
            &source,
            version.ordinal,
            super::checkpoint_contributions::MAX_BYTES,
        )?
        else {
            return Ok(false);
        };
        Original::from_contribution(
            tx,
            &item,
            version.ordinal,
            false,
            tx.crypto().version_file(),
            &crate::core::storage::manifest_pages::TxPages(tx),
        )?
    };
    original.check_source(tx)?;
    if original.epoch != version.epoch
        || original.time_ms != version.time_ms
        || original.record_body != version.original_record_body
    {
        return Err(invalid(
            "Compacted projection differs from its retained original",
        ));
    }
    Ok(true)
}

pub(super) fn read_position(tx: &impl TxRead, key: &[u8]) -> Result<Option<Original>> {
    if !tx.table_exists(Table::CheckpointMergedOriginals)? {
        return Ok(None);
    }
    tx.get_raw_bounded(
        Table::CheckpointMergedOriginals,
        key,
        local_value_pages::LOCAL_VALUE_PAGE_BYTES + 128,
    )?
    .map(|sealed| open(tx, key, &sealed))
    .transpose()
}

/// Resolve a direct carrier within the budget of a projected author hint.
/// A contribution-backed carrier is handled by the bounded contribution reader.
pub(super) fn version_hint_original(
    tx: &impl TxRead,
    key: &[u8],
    budget: usize,
) -> Result<Option<Original>> {
    if !tx.table_exists(Table::CheckpointMergedOriginals)? {
        return Ok(None);
    }
    let table = Table::CheckpointMergedOriginals;
    let Some(root) = tx.get_raw_budgeted(table, key, budget)? else {
        return Ok(None);
    };
    let current = reader::current_reference(tx, key, &root)?;
    let original = if let Some((file, digest)) = current {
        let remaining = budget - root.len();
        let Some(row) =
            tx.get_raw_budgeted(Table::Entries, &file.0, remaining.saturating_sub(32))?
        else {
            return Ok(None);
        };
        let Some(entry) =
            super::entry_store::open_entry(tx, &file, &row, remaining.saturating_sub(32))?
        else {
            return Ok(None);
        };
        let original = reader::current_original(tx, &entry.input)?;
        if original.key() != key || original.encoded_hash() != digest {
            return Err(invalid(
                "Current projection carrier differs from its pooled original",
            ));
        }
        original
    } else {
        if local_value_pages::physical_read_cost(tx, table, key, &root)? > budget {
            return Ok(None);
        }
        if !local_value_pages::is_page_root(&root) {
            let plain = tx.crypto().open(table.name(), key, &root)?;
            if plain.get(68) != Some(&0x1a) {
                return Ok(None);
            }
        }
        open(tx, key, &root)?
    };
    if !original.eligible || original.encode()?.len() + 128 > budget {
        return Ok(None);
    }
    if current.is_none() {
        original.check_source(tx)?;
    }
    Ok(Some(original))
}

pub(in crate::core) fn verify_replay_carrier(
    baseline: &impl TxRead,
    replay: &impl TxRead,
    key: &[u8],
    replay_root: &[u8],
) -> Result<()> {
    let source = read_position(baseline, key)?
        .ok_or_else(|| invalid("Fenced referenced original is missing"))?;
    let (candidate, inline) = reader::read_carrier(replay, key, replay_root)?;
    if !inline || !source.same_original(&candidate) {
        return Err(invalid(
            "Replayed referenced original differs from the baseline",
        ));
    }
    Ok(())
}

impl WireValue for pb::LocalCheckpointMergedOriginal {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(self.encode_to_vec())
    }

    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        crate::core::wire::decode_message(bytes)
    }
}

pub(super) fn history_version(
    tx: &(impl TxRead + ?Sized),
    position: &[u8; 44],
) -> Result<super::metadata_store::StoredVersion> {
    let (device, seq) = super::metadata_store::decode_segment_key(&position[..40])?;
    let ordinal = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&position[40..])?);
    let value = tx
        .get_sealed_bounded::<pb::LocalCheckpointMergedOriginal>(
            Table::CheckpointMergedOriginals,
            position,
            ORIGINAL_MAX_BYTES,
        )?
        .ok_or_else(|| invalid("Historical pool body is missing"))?;
    let epoch = KeyEpoch(crate::core::helpers::try_bytes_into(&value.key_epoch)?);
    let hash = crate::core::helpers::try_bytes_into(&value.source_hash)?;
    if !value.contribution_body_hash.is_empty()
        || tx.segment_hash(&device, seq)? != Some(hash)
        || tx
            .segment_meta(&device, seq)?
            .is_some_and(|meta| meta.epoch != epoch)
    {
        return Err(invalid(
            "Historical pool source differs from its permanent position",
        ));
    }
    let body = HashedBytes::new(value.record_body);
    let IndexRecord::Version(record) = crate::core::wire::records::decode_record_with_file(
        &body,
        device,
        tx.crypto().version_file(),
        &super::manifest_pages::TxPages(tx),
    )?
    else {
        return Err(invalid("Historical pool body is not a version"));
    };
    Ok(super::metadata_store::StoredVersion {
        record,
        device,
        seq,
        ordinal,
        epoch,
        time_ms: value.committed_epoch_ms,
        original_record_body: body,
    })
}

pub(super) fn inline_history_cost(
    tx: &(impl TxRead + ?Sized),
    position: &[u8; 44],
) -> Result<usize> {
    let root = tx
        .get_raw_bounded(
            Table::CheckpointMergedOriginals,
            position,
            local_value_pages::LOCAL_VALUE_PAGE_BYTES + 128,
        )?
        .ok_or_else(|| invalid("Retained version carrier is missing"))?;
    read_cost(tx, position, &root)
}

pub(super) fn inline_history_body(
    tx: &(impl TxRead + ?Sized),
    position: &[u8; 44],
    budget: usize,
) -> Result<(Vec<u8>, usize)> {
    let cost = inline_history_cost(tx, position)?;
    if cost > budget {
        return Err(invalid("Retained version carrier exceeds its read budget"));
    }
    let root = tx
        .get_raw_bounded(
            Table::CheckpointMergedOriginals,
            position,
            local_value_pages::LOCAL_VALUE_PAGE_BYTES + 128,
        )?
        .ok_or_else(|| invalid("Retained version carrier is missing"))?;
    if let Some((file, digest)) = reader::current_reference(tx, position, &root)? {
        let current = super::entry_store::entry(tx, &file)?
            .ok_or_else(|| invalid("Current projection carrier is missing"))?;
        let original = reader::current_original(tx, &current.input)?;
        if original.key() != position || original.encoded_hash() != digest {
            return Err(invalid(
                "Current projection carrier differs from its pooled original",
            ));
        }
        return Ok((original.record_body.into_body(), cost));
    }
    Ok((
        history_version(tx, position)?
            .original_record_body
            .into_body(),
        cost,
    ))
}

pub(super) fn inline_version_matches(
    tx: &impl TxRead,
    key: &[u8],
    version: &super::metadata_store::StoredVersion,
) -> Result<bool> {
    let Some(original) = exact_inline_version(tx, key, version)? else {
        return Ok(false);
    };
    let position = segment_key(&version.device, version.seq);
    let Some(admitted) = super::checkpoint_contributions::original_of_kind_at(
        tx,
        crate::core::index::checkpoint::ContributionKind::Entries,
        &position,
        version.ordinal,
        super::checkpoint_contributions::MAX_BYTES,
    )?
    else {
        return Ok(false);
    };
    let admitted = Original::from_contribution(
        tx,
        &admitted,
        version.ordinal,
        true,
        tx.crypto().version_file(),
        &crate::core::storage::manifest_pages::TxPages(tx),
    )?;
    if !admitted.same_original(&original) {
        return Err(invalid(
            "Unpublished pool carrier differs from its admitted original",
        ));
    }
    Ok(true)
}

pub(super) fn exact_inline_version(
    tx: &impl TxRead,
    key: &[u8],
    version: &super::metadata_store::StoredVersion,
) -> Result<Option<Original>> {
    if !tx.table_exists(Table::CheckpointMergedOriginals)? {
        return Ok(None);
    }
    let Some(sealed) = tx.get_raw_bounded(
        Table::CheckpointMergedOriginals,
        key,
        local_value_pages::LOCAL_VALUE_PAGE_BYTES + 128,
    )?
    else {
        return Ok(None);
    };
    let (original, inline) = reader::read_carrier(tx, key, &sealed)?;
    original.check_source(tx)?;
    if original.epoch != version.epoch
        || original.time_ms != version.time_ms
        || original.record_body != version.original_record_body
    {
        return Err(invalid("Version source differs from its pooled original"));
    }
    Ok((inline && original.eligible).then_some(original))
}

/// Install a writer's already-applied source at its permanent position.
/// The caller has accepted the signed segment in this same transaction.
pub(super) fn insert_applied_own_version(
    tx: &WriteTx<'_>,
    source: SegmentRef,
    version: &super::metadata_store::StoredVersion,
) -> Result<bool> {
    let original = Original {
        source,
        ordinal: version.ordinal,
        epoch: version.epoch,
        time_ms: version.time_ms,
        record_body: version.original_record_body.clone(),
        eligible: true,
    };
    let key = original.key();
    if tx
        .get_raw_prefix(Table::CheckpointMergedOriginals, &key, 0)?
        .is_some()
    {
        return Ok(false);
    }
    local_value_pages::write(
        tx,
        Table::CheckpointMergedOriginals,
        &key,
        &original.encode()?,
    )?;
    Ok(true)
}

pub(in crate::core) fn original(
    tx: &ReadTx<'_>,
    device: DeviceId,
    seq: u64,
    ordinal: u32,
) -> Result<Original> {
    let key = [segment_key(&device, seq).as_slice(), &ordinal.to_be_bytes()].concat();
    let item = read_position(tx, &key)?.ok_or_else(|| invalid("Merged original is missing"))?;
    item.check_source(tx)?;
    Ok(item)
}
/// Verify the merged original against the independently admitted contribution.
pub(in crate::core) fn verify_admitted_original(
    tx: &ReadTx<'_>,
    item: &crate::core::index::checkpoint_inputs::ClassifiedContribution,
) -> Result<()> {
    let ordinal = item
        .contribution
        .key()
        .get(40..44)
        .ok_or_else(|| invalid("Admitted original ordinal is missing"))?;
    let ordinal = u32::from_be_bytes(crate::core::helpers::try_bytes_into(ordinal)?);
    let expected = Original::from_contribution(
        tx,
        item,
        ordinal,
        true,
        tx.crypto().version_file(),
        &crate::core::storage::manifest_pages::TxPages(tx),
    )?;
    let loaded = original(tx, expected.source.device, expected.source.seq, ordinal)?;
    if !loaded.eligible || !loaded.same_original(&expected) {
        return Err(invalid("Merged original differs from admitted bytes"));
    }
    Ok(())
}
/// Seek the next preserved ordinal of one source without walking discarded records.
pub(in crate::core) fn next_source_original(
    tx: &ReadTx<'_>,
    source: SegmentRef,
    ordinal: u32,
) -> Result<Option<Original>> {
    let prefix = segment_key(&source.device, source.seq);
    let start = [prefix.as_slice(), &ordinal.to_be_bytes()].concat();
    let end = crate::core::helpers::prefix_end(&prefix);
    let Some((key, value)) = tx.first_raw_bounded(
        Table::CheckpointMergedOriginals,
        &start,
        Some(&end),
        44,
        local_value_pages::LOCAL_VALUE_PAGE_BYTES + 128,
    )?
    else {
        return Ok(None);
    };
    let item = open(tx, &key, &value)?;
    if item.source != source {
        return Err(invalid("Merged original source identity differs"));
    }
    item.check_source(tx)?;
    Ok(Some(item))
}

pub(in crate::core) fn visit_source_originals(
    tx: &ReadTx<'_>,
    source: SegmentRef,
    mut visit: impl FnMut(Original) -> Result<()>,
) -> Result<()> {
    let prefix = segment_key(&source.device, source.seq);
    let end = crate::core::helpers::prefix_end(&prefix);
    tx.visit_raw(
        Table::CheckpointMergedOriginals,
        &prefix,
        Some(&end),
        |key, value| {
            let item = open(tx, key, value)?;
            if item.source != source {
                return Err(invalid("Merged original source identity differs"));
            }
            item.check_source(tx)?;
            visit(item)
        },
    )
}

pub(in crate::core) fn in_writer(tx: &WriteTx<'_>, key: &[u8]) -> Result<Original> {
    read_position(tx, key)?.ok_or_else(|| invalid("Merged selected original is missing"))
}

pub(in crate::core) fn insert(
    tx: &WriteTx<'_>,
    item: &Original,
    p: &mut Progress,
    step_max_bytes: usize,
) -> Result<bool> {
    item.check_source(tx)?;
    let mut bytes = item.encode()?;
    let cost = bytes
        .len()
        .checked_add(128)
        .ok_or_else(|| invalid("Original merge byte total overflow"))?;
    if p.1
        .checked_add(cost)
        .and_then(|n| n.checked_add(CONTROL_RESERVE_BYTES))
        .is_none_or(|n| n > step_max_bytes)
    {
        if p.1 != 0 {
            return Ok(false);
        }
        return Err(invalid(
            "Complete original cannot fit captured merge budget",
        ));
    }
    p.1 += cost;
    let key = item.key();
    let previous = read_position(tx, &key)?;
    if let Some(old) = previous {
        if !old.same_original(item) {
            return Err(invalid(
                "Merged original carrier conflicts at the same position",
            ));
        }
        if old.eligible || !item.eligible {
            return Ok(true);
        }
        bytes = item.encode()?;
    } else {
        p.0.original_count =
            p.0.original_count
                .checked_add(1)
                .ok_or_else(|| invalid("Merged original count overflow"))?;
    }
    local_value_pages::write(tx, Table::CheckpointMergedOriginals, &key, &bytes)?;
    Ok(true)
}

/// Point to the exact admitted contribution when both pool ranges retain
/// the same witness. The digest binds the canonical contribution value,
/// including its source stamp and opaque record. The private generation
/// still streams its inline body.
pub(in crate::core) fn compact_carriers(
    tx: &WriteTx<'_>,
    after: &[u8],
    maximum_count: usize,
) -> Result<Option<Vec<u8>>> {
    let mut cursor = after.to_vec();
    let mut remaining = ORIGINAL_MAX_BYTES * 2 + 32 * 1024;
    for step in 0..maximum_count {
        let start = if cursor.is_empty() {
            Vec::new()
        } else {
            [&cursor[..], &[0]].concat()
        };
        let Some((key, sealed)) = tx.first_raw_bounded(
            Table::CheckpointMergedOriginals,
            &start,
            None,
            44,
            local_value_pages::LOCAL_VALUE_PAGE_BYTES + 128,
        )?
        else {
            return Ok(None);
        };
        if key.len() != 44 {
            return Err(invalid("Invalid merged original position"));
        }
        let cost = read_cost(tx, &key, &sealed)?;
        if step != 0 && cost + super::checkpoint_contributions::MAX_BYTES > remaining {
            break;
        }
        let (original, inline) = reader::read_carrier(tx, &key, &sealed)?;
        let admitted =
            super::checkpoint_contributions::original_at(tx, &key[..40], original.ordinal)?;
        let (own_table, own_key) = super::unpublished::original_address(tx, &key[32..])?;
        let pinned = (own_table == Table::CheckpointMergedOriginals && own_key == key)
            || (admitted.is_some()
                && super::entry_store::history_references_pool(tx, &original, &key)?);
        if let Some(admitted) = admitted {
            let retained = super::checkpoint_contributions::open_original(
                tx,
                &admitted,
                tx.crypto().version_file(),
                &super::manifest_pages::TxPages(tx),
            )?;
            if retained.source() != original.source
                || retained.ordinal() != original.ordinal
                || retained.key_epoch() != original.epoch
                || retained.commit().commit_time_ms != original.time_ms
                || retained.original() != &original.record_body
            {
                return Err(invalid(
                    "Merged original differs from admitted contribution",
                ));
            }
            if pinned || super::checkpoint_contributions::shares_pool_body(tx, &admitted)? {
                if pinned && inline {
                    super::checkpoint_contributions::share_pinned_body(tx, &admitted)?;
                }
                remaining = remaining
                    .saturating_sub(cost.saturating_add(admitted.contribution.value().len()));
                cursor = key;
                continue;
            }
            if cursor.get(..40) != key.get(..40) {
                let mut scan_budget = remaining
                    .saturating_sub(cost.saturating_add(admitted.contribution.value().len() + 512));
                let before = scan_budget;
                compact_segment_versions(
                    tx,
                    crate::core::helpers::try_bytes_into(&key[..40])?,
                    &mut scan_budget,
                )?;
                remaining -= before - scan_budget;
            }
            if super::checkpoint_contributions::share_current_body(tx, &admitted, &original)? {
                super::source_index::drop_retained_version_hint(tx, &retained)?;
                let marker = [
                    super::current_entry_ref::MERGED_ADMISSION,
                    &[u8::from(original.eligible)],
                ]
                .concat();
                tx.remove_raw(Table::CheckpointMergedOriginals, &key)?;
                local_value_pages::write(tx, Table::CheckpointMergedOriginals, &key, &marker)?;
                remaining = remaining
                    .saturating_sub(cost.saturating_add(admitted.contribution.value().len()));
                cursor = key;
                continue;
            }
            let hint_max = super::source_index::INLINE_VERSION_HINT_MAX_BYTES;
            let original_bytes =
                super::checkpoint_contributions::original_read_bytes(tx, &admitted)?
                    .ok_or_else(|| invalid("Admitted original carrier is missing"))?;
            if original_bytes <= hint_max
                && super::checkpoint_contributions::descriptor_read_bytes(tx, &key[..40])?
                    .saturating_add(32)
                    <= hint_max - original_bytes
            {
                super::source_index::drop_retained_version_hint(tx, &retained)?;
            } else if !super::source_index::has_version_hint(tx, &original)? {
                // The direct carrier remains the bounded reader's backing.
                remaining = remaining.saturating_sub(cost.saturating_add(original_bytes));
                cursor = key;
                continue;
            }
            local_value_pages::write(
                tx,
                Table::CheckpointMergedOriginals,
                &key,
                &pb::LocalCheckpointMergedOriginal {
                    eligible: original.eligible,
                    contribution_body_hash: blake3::hash(admitted.contribution.value())
                        .as_bytes()
                        .to_vec(),
                    ..Default::default()
                }
                .encode_to_vec(),
            )?;
            remaining = remaining.saturating_sub(admitted.contribution.value().len() + 512);
        }
        remaining = remaining.saturating_sub(cost);
        cursor = key;
    }
    Ok(Some(cursor))
}

fn compact_segment_versions(
    tx: &WriteTx<'_>,
    source: [u8; 40],
    remaining: &mut usize,
) -> Result<()> {
    let Some(length) = tx.raw_value_length(
        Table::SegVersions,
        &source,
        super::unpublished::SOURCE_RECORD_MAX_COUNT * 40 + 128,
    )?
    else {
        return Ok(());
    };
    if length > *remaining {
        return Ok(());
    }
    *remaining -= length;
    let Some(row) = tx.get_raw_bounded(
        Table::SegVersions,
        &source,
        super::unpublished::SOURCE_RECORD_MAX_COUNT * 40 + 128,
    )?
    else {
        return Ok(());
    };
    if row.starts_with(POOLED_SEGMENT_VERSIONS)
        || row.len() <= POOLED_SEGMENT_VERSIONS.len() + 32 + 128
        || tx
            .get_raw_prefix(Table::Unpublished, &source[32..40], 0)?
            .is_some()
    {
        return Ok(());
    }
    let accepted = Vec::<crate::core::index::VersionId>::decode_wire(&row)?;
    let Some(retained) =
        super::checkpoint_contributions::segment_version_ids_bounded(tx, &source, remaining)?
    else {
        return Ok(());
    };
    let mut commitment = blake3::hash(&retained.encode_wire()?).as_bytes().to_vec();
    if accepted != retained {
        let mut selection = vec![0; retained.len().div_ceil(8)];
        let mut next = accepted.iter().peekable();
        for (index, id) in retained.iter().enumerate() {
            if next.peek().copied() == Some(id) {
                selection[index / 8] |= 1 << (index % 8);
                next.next();
            }
        }
        if next.peek().is_some() {
            return Ok(());
        }
        commitment.extend_from_slice(&selection);
    }
    let sealed = tx
        .crypto()
        .seal(Table::SegVersions.name(), &source, &commitment)?;
    let reference = [POOLED_SEGMENT_VERSIONS, sealed.as_slice()].concat();
    if reference.len() < row.len() {
        tx.put_raw(Table::SegVersions, &source, &reference)?;
    }
    Ok(())
}

pub(in crate::core) fn check_rows(tx: &ReadTx<'_>, expected_count: u64) -> Result<()> {
    let mut count = 0;
    tx.visit_raw(Table::CheckpointMergedOriginals, &[], None, |key, _| {
        if key.len() != 44 {
            return Err(invalid("Merged original key length differs"));
        }
        original(
            tx,
            DeviceId(crate::core::helpers::try_bytes_into(&key[..32])?),
            u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key[32..40])?),
            u32::from_be_bytes(crate::core::helpers::try_bytes_into(&key[40..])?),
        )?;
        count += 1;
        Ok(())
    })?;
    if count != expected_count {
        return Err(invalid("Merged original cardinality differs"));
    }
    Ok(())
}

#[cfg(test)]
mod phase_tests {
    use super::*;

    #[test]
    fn active_carriers_precede_completion_on_wire_and_in_progress() -> Result<()> {
        let mut progress = Progress::fresh();
        progress.0.phase = CONTAINERS;
        progress.next_phase();
        assert_eq!(progress.0.phase, ACTIVE_CARRIERS);
        assert_eq!(progress.encode_wire()?, [0x08, 7]);
        progress.next_phase();
        assert_eq!(progress.0.phase, COMPLETE);
        assert_eq!(progress.encode_wire()?, [0x08, 8]);
        assert!(Progress::decode_wire(&[]).is_err());
        Ok(())
    }
}

#[cfg(feature = "work-metrics")]
pub(in crate::core) fn measure_version_witnesses(tx: &ReadTx<'_>) -> Result<serde_json::Value> {
    use crate::core::work_metrics::WorkMeasurement;
    use std::time::Instant;

    let mut byte_counts = Vec::new();
    let mut first_ns = Vec::new();
    let mut repeated_ns = Vec::new();
    let mut compact = 0u64;
    let mut fallback = 0u64;
    let mut missing = 0u64;
    super::entry_store::visit(tx, |_, entry| {
        let input = entry.input;
        let source = segment_key(&input.device, input.seq);
        let position = [source.as_slice(), &input.ordinal.to_be_bytes()].concat();
        let probe = || -> Result<(u64, u64)> {
            let observation = WorkMeasurement::begin_thread()?;
            let started = Instant::now();
            let witness = super::source_index::version_witness(
                tx,
                &input.device,
                input.seq,
                input.ordinal,
                &input.record.file,
                &input.record.id,
            )?;
            let duration = started.elapsed().as_nanos() as u64;
            let bytes = observation.finish().metadata_value_read_bytes;
            let witness = witness.ok_or_else(|| invalid("D3 selected witness unavailable"))?;
            if witness.body != input.original_record_body
                || witness.time_ms != input.time_ms
                || witness.epoch != input.epoch
                || bytes > 1024
            {
                return Err(invalid(&format!(
                    "D3 selected version witness differs or exceeds 1024 B: {bytes}"
                )));
            }
            Ok((duration, bytes))
        };
        let (duration, bytes) = probe()?;
        let (repeated, _) = probe()?;
        let merged = tx.get_raw(Table::CheckpointMergedOriginals, &position)?;
        let Some(merged) = merged else {
            missing += 1;
            return Ok(());
        };
        let plain =
            tx.crypto()
                .open(Table::CheckpointMergedOriginals.name(), &position, &merged)?;
        if plain.starts_with(reader::CURRENT_REFERENCE)
            || plain.starts_with(super::current_entry_ref::MERGED_ADMISSION)
        {
            compact += 1;
        } else {
            fallback += 1;
        }
        byte_counts.push(bytes);
        first_ns.push(duration);
        repeated_ns.push(repeated);
        Ok(())
    })?;
    let p99 = |values: &mut [u64]| {
        values.sort_unstable();
        values
            .get((values.len() * 99).div_ceil(100).saturating_sub(1))
            .copied()
    };
    Ok(serde_json::json!({
        "compact_reads_count": compact,
        "fallback_reads_count": fallback,
        "missing_pool_count": missing,
        "read_p99_bytes": p99(&mut byte_counts),
        "read_max_bytes": byte_counts.last(),
        "first_p99_ns": p99(&mut first_ns),
        "repeated_p99_ns": p99(&mut repeated_ns),
    }))
}
