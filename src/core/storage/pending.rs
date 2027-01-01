//! Bounded durable publication tail and exact original commit facts.

use super::metadata_store::{StoredVersion, Table, TxRead, WriteTx};
use crate::core::index::{DeviceId, IndexRecord, KeyEpoch, RecordCommit};
use crate::core::wire::{HashedBytes, WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;

pub(in crate::core) const STATE_KEY: &[u8] = b"pending-publication/v1";
const RESUME_KEY: &[u8] = b"pending-publication-resume/v1";
pub(in crate::core) const MAX_RECORD_COUNT: usize = super::unpublished::SOURCE_RECORD_MAX_COUNT;
// Reserve one MiB of the 32 MiB container for signed context and framing.
pub(in crate::core) const MAX_PAYLOAD_BYTES: u64 = 31 * 1024 * 1024;

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}

struct ResumeHint(u64);
impl WireValue for ResumeHint {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(self.0.to_be_bytes().to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        Ok(Self(u64::from_be_bytes(
            crate::core::helpers::try_bytes_into(bytes)?,
        )))
    }
}

/// A fixed-width scheduling hint; the complete tail is checked before signing.
pub(in crate::core) fn resume_id(tx: &impl TxRead) -> Result<Option<u64>> {
    Ok(tx
        .get_raw_bounded(Table::Settings, RESUME_KEY, 128)?
        .map(|sealed| {
            ResumeHint::decode_wire(&tx.crypto().open(
                Table::Settings.name(),
                RESUME_KEY,
                &sealed,
            )?)
        })
        .transpose()?
        .and_then(|hint| (hint.0 != 0).then_some(hint.0)))
}

pub(in crate::core) fn put_state(
    tx: &WriteTx<'_>,
    state: &pb::LocalPendingPublication,
) -> Result<()> {
    tx.put_sealed(Table::Settings, STATE_KEY, state)?;
    tx.put_sealed(Table::Settings, RESUME_KEY, &ResumeHint(state.first_id))
}

impl WireValue for pb::LocalPendingRecord {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        if self.original_record.is_empty()
            || self.original_record.len()
                > crate::core::vault::write_options::CONTENT_RECORD_MAX_BYTES
        {
            return Err(invalid("Invalid pending original"));
        }
        Ok(self.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value: Self = crate::core::wire::decode_message(bytes)?;
        value.encode_wire()?;
        Ok(value)
    }
}

impl WireValue for pb::LocalReturnJournalEntry {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        if self.phase == 5 {
            if self.original_record.is_empty()
                || self.committed_epoch_ms != 0
                || !self.replayed_version.is_empty()
                || self.expired
                || !self.displaced_version.is_empty()
            {
                return Err(invalid("Invalid return pack marker"));
            }
            return Ok(self.encode_to_vec());
        }
        if self.phase != 0 {
            if self.phase > 4
                || !(self.original_record.is_empty() || self.original_record.len() == 32)
                || self.committed_epoch_ms != 0
                || !self.replayed_version.is_empty()
                || self.expired
                || !self.displaced_version.is_empty()
            {
                return Err(invalid("Invalid return journal phase"));
            }
            return Ok(self.encode_to_vec());
        }
        if self.original_record.is_empty()
            || self.original_record.len()
                > crate::core::vault::write_options::CONTENT_RECORD_MAX_BYTES
            || !(self.replayed_version.is_empty() || self.replayed_version.len() == 32)
            || (self.expired && !self.replayed_version.is_empty())
            || !(self.displaced_version.is_empty() || self.displaced_version.len() == 32)
            || (!self.displaced_version.is_empty() && self.replayed_version.is_empty())
        {
            return Err(invalid("Invalid return journal original"));
        }
        Ok(self.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value: Self = crate::core::wire::decode_message(bytes)?;
        if value.encode_wire()? != bytes {
            return Err(invalid("Noncanonical return journal original"));
        }
        Ok(value)
    }
}
impl WireValue for pb::LocalPendingPublication {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        if self.record_count == 0 {
            if self.first_id != 0
                || self.planned_sequence != 0
                || !self.key_epoch.is_empty()
                || self.payload_length_bytes != 0
                || self.min_committed_epoch_ms != 0
                || self.max_committed_epoch_ms != 0
                || self.referenced_content_bytes != 0
            {
                return Err(invalid("Invalid empty pending tail"));
            }
        } else if self.record_count as usize > MAX_RECORD_COUNT
            || self.first_id == 0
            || self
                .last_allocated_id
                .checked_sub(self.first_id)
                .and_then(|n| n.checked_add(1))
                != Some(u64::from(self.record_count))
            || self.planned_sequence == 0
            || self.key_epoch.len() != 32
            || self.payload_length_bytes == 0
            || self.payload_length_bytes > MAX_PAYLOAD_BYTES
            || self.min_committed_epoch_ms > self.max_committed_epoch_ms
        {
            return Err(invalid("Invalid pending tail"));
        }
        Ok(self.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value: Self = crate::core::wire::decode_message(bytes)?;
        value.encode_wire()?;
        Ok(value)
    }
}

pub(in crate::core) fn state(tx: &impl TxRead) -> Result<pb::LocalPendingPublication> {
    tx.get_raw_bounded(Table::Settings, STATE_KEY, 512)?
        .map(|sealed| {
            pb::LocalPendingPublication::decode_wire(&tx.crypto().open(
                Table::Settings.name(),
                STATE_KEY,
                &sealed,
            )?)
        })
        .transpose()
        .map(|state| state.unwrap_or_default())
}

pub(in crate::core) fn wire_length(body: &HashedBytes, commit: RecordCommit) -> u64 {
    let length = crate::core::wire::generated::IndexRecord {
        body: body.body().to_vec(),
        committed_epoch_ms: commit.commit_time_ms,
    }
    .encoded_len();
    (1 + prost::encoding::encoded_len_varint(length as u64) + length) as u64
}

pub(in crate::core) struct Batch {
    pub(in crate::core) state: pb::LocalPendingPublication,
    pub(in crate::core) records: Vec<IndexRecord>,
    pub(in crate::core) bodies: Vec<HashedBytes>,
    pub(in crate::core) commits: Vec<RecordCommit>,
}

pub(in crate::core) fn load(tx: &impl TxRead, own: DeviceId) -> Result<Batch> {
    let state = state(tx)?;
    if resume_id(tx)? != (state.record_count != 0).then_some(state.first_id) {
        return Err(invalid("Pending scheduling hint differs from its tail"));
    }
    if state.record_count != 0
        && tx.frontier(&own)?.map_or(1, |f| f.seq.saturating_add(1)) != state.planned_sequence
    {
        return Err(invalid(
            "Pending tail does not follow the accepted local frontier",
        ));
    }
    let mut batch = Batch {
        state,
        records: Vec::new(),
        bodies: Vec::new(),
        commits: Vec::new(),
    };
    let mut length = 0;
    let mut oldest = u64::MAX;
    let mut latest = 0;
    let mut referenced_content_bytes = 0u64;
    for ordinal in 0..batch.state.record_count {
        let key = (batch.state.first_id + u64::from(ordinal)).to_be_bytes();
        let row = tx
            .get_sealed::<pb::LocalPendingRecord>(Table::Pending, &key)?
            .ok_or_else(|| invalid("Pending original is missing"))?;
        let body = HashedBytes::new(row.original_record);
        let record = crate::core::wire::records::decode_record_with_file(
            &body,
            own,
            tx.crypto().version_file(),
            &super::manifest_pages::TxPages(tx),
        )?;
        if !matches!(
            record,
            IndexRecord::Version(_)
                | IndexRecord::Manifest(_)
                | IndexRecord::PackLocator(_)
                | IndexRecord::SyncPosition(_)
        ) {
            return Err(invalid("Pending tail contains a control record"));
        }
        let commit = RecordCommit {
            commit_time_ms: row.committed_epoch_ms,
        };
        length += wire_length(&body, commit);
        oldest = oldest.min(commit.commit_time_ms);
        latest = latest.max(commit.commit_time_ms);
        referenced_content_bytes =
            referenced_content_bytes.saturating_add(record_content_bytes(&record));
        batch.records.push(record);
        batch.bodies.push(body);
        batch.commits.push(commit);
    }
    if tx.row_count(Table::Pending)? != u64::from(batch.state.record_count)
        || length != batch.state.payload_length_bytes
        || referenced_content_bytes != batch.state.referenced_content_bytes
        || (batch.state.record_count != 0
            && (oldest != batch.state.min_committed_epoch_ms
                || latest != batch.state.max_committed_epoch_ms))
    {
        return Err(invalid("Pending tail cardinality or commit facts differ"));
    }
    Ok(batch)
}

pub(in crate::core) fn clear(
    tx: &WriteTx<'_>,
    original: &pb::LocalPendingPublication,
) -> Result<()> {
    if state(tx)? != *original {
        return Err(invalid("Pending publication tail changed"));
    }
    for ordinal in 0..original.record_count {
        tx.remove_raw(
            Table::Pending,
            &(original.first_id + u64::from(ordinal)).to_be_bytes(),
        )?;
    }
    put_state(
        tx,
        &pb::LocalPendingPublication {
            last_allocated_id: original.last_allocated_id,
            ..Default::default()
        },
    )
}

pub(in crate::core) fn contains_source(
    tx: &impl TxRead,
    own: DeviceId,
    source: &StoredVersion,
) -> Result<bool> {
    let state = state(tx)?;
    if state.record_count == 0 || source.device != own || source.seq != state.planned_sequence {
        return Ok(false);
    }
    if source.ordinal >= state.record_count || source.epoch.0.as_slice() != state.key_epoch {
        return Err(invalid("Pending source position differs"));
    }
    let key = (state.first_id + u64::from(source.ordinal)).to_be_bytes();
    let row = tx
        .get_sealed::<pb::LocalPendingRecord>(Table::Pending, &key)?
        .ok_or_else(|| invalid("Pending source original is missing"))?;
    if row.original_record != source.original_record_body.body()
        || row.committed_epoch_ms != source.time_ms
    {
        return Err(invalid(
            "Pending source differs from its committed original",
        ));
    }
    Ok(true)
}

pub(in crate::core) fn epoch(state: &pb::LocalPendingPublication) -> Result<KeyEpoch> {
    Ok(KeyEpoch(crate::core::helpers::try_bytes_into(
        &state.key_epoch,
    )?))
}

/// Body charge is independent of the encoded metadata length. A version is
/// charged the upper bound of its units' stored copies, plaintext plus nonce
/// and tag each, whatever scheme its copies actually use; a pack slot is
/// charged its exact length.
pub(in crate::core) fn record_content_bytes(record: &IndexRecord) -> u64 {
    match record {
        IndexRecord::Version(version) => version.content().map_or(0, |body| {
            body.units
                .iter()
                .map(crate::core::index::UnitRef::stored_len_bound)
                .sum()
        }),
        IndexRecord::PackLocator(locator) => {
            locator.pack.pack_id().map_or(0, |pack| pack.length_bytes())
        }
        _ => 0,
    }
}
