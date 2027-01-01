//! Durable exclusion of metadata and physical CAS mutation during shadow building.

use super::kv::{KvReadTx, KvTableError, KvWriteTx};
use super::metadata_store::{Table, TxRead, WriteTx, db_error};
use crate::core::wire::{WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;

pub(in crate::core) const KEY: &[u8] = b"checkpoint-materialization-fence/v1";
const COUNTER_KEY: &[u8] = b"checkpoint-materialization-last-fence/v1";
const MAX_BYTES: usize = 256;

#[derive(Clone, PartialEq, Eq)]
pub(in crate::core) struct Fence(pub(in crate::core) pb::LocalCheckpointWriterFence);

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}
impl WireValue for Fence {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        if self.0.manifest_hash.len() != 32
            || self.0.admission_revision == 0
            || self.0.generation == 0
        {
            return Err(invalid("Invalid checkpoint writer fence"));
        }
        Ok(self.0.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(invalid("Checkpoint writer fence exceeds its bound"));
        }
        let value = Self(crate::core::wire::decode_message(bytes)?);
        if value.encode_wire()? != bytes {
            return Err(invalid("Noncanonical checkpoint writer fence"));
        }
        Ok(value)
    }
}
struct Counter(u64);

#[cfg(test)]
mod counter_tests {
    use super::*;

    #[test]
    fn fence_counter_requires_a_canonical_nonzero_varint() -> Result<()> {
        let wire = Counter(128).encode_wire()?;
        assert_eq!(wire, [0x08, 0x80, 0x01]);
        assert_eq!(Counter::decode_wire(&wire)?.0, 128);
        assert!(Counter::decode_wire(&[]).is_err());
        assert!(Counter::decode_wire(&[0x08, 0x81, 0]).is_err());
        Ok(())
    }
}

impl WireValue for Counter {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        if self.0 == 0 {
            return Err(invalid("Checkpoint fence counter is zero"));
        }
        Ok(pb::LocalCounter {
            last_allocated: self.0,
        }
        .encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let p: pb::LocalCounter = crate::core::wire::decode_message(bytes)?;
        let value = Self(p.last_allocated);
        if value.encode_wire()? != bytes {
            return Err(invalid("Noncanonical checkpoint fence counter"));
        }
        Ok(value)
    }
}

pub(in crate::core) fn current(tx: &impl TxRead) -> Result<Option<Fence>> {
    tx.get_sealed_bounded(Table::CompactionJournal, KEY, MAX_BYTES)
}
pub(in crate::core) fn check(tx: &impl TxRead) -> Result<()> {
    let counter =
        tx.get_sealed_bounded::<Counter>(Table::CompactionJournal, COUNTER_KEY, MAX_BYTES)?;
    if let Some(owner) = current(tx)? {
        if counter.is_none_or(|counter| counter.0 != owner.0.generation) {
            return Err(invalid("Checkpoint writer fence allocation differs"));
        }
    }
    Ok(())
}

pub(in crate::core) fn acquire(tx: &WriteTx<'_>, hash: [u8; 32], revision: u64) -> Result<Fence> {
    if current(tx)?.is_some() {
        return Err(Error::Locked(
            "Checkpoint materialization owns the writer fence".into(),
        ));
    }
    let generation = tx
        .get_sealed_bounded::<Counter>(Table::CompactionJournal, COUNTER_KEY, MAX_BYTES)?
        .map_or(0, |c| c.0)
        .checked_add(1)
        .ok_or_else(|| invalid("Checkpoint fence allocation overflow"))?;
    let fence = Fence(pb::LocalCheckpointWriterFence {
        manifest_hash: hash.to_vec(),
        admission_revision: revision,
        generation,
    });
    tx.put_sealed(Table::CompactionJournal, COUNTER_KEY, &Counter(generation))?;
    tx.put_sealed(Table::CompactionJournal, KEY, &fence)?;
    Ok(fence)
}

pub(in crate::core) fn require_owner(tx: &impl TxRead, owner: &Fence) -> Result<()> {
    check_generation(tx, owner)?;
    if current(tx)?.as_ref() != Some(owner) {
        return Err(Error::Locked(
            "Checkpoint writer fence owner changed".into(),
        ));
    }
    Ok(())
}
pub(in crate::core) fn check_generation(tx: &impl TxRead, owner: &Fence) -> Result<()> {
    let counter = tx
        .get_sealed_bounded::<Counter>(Table::CompactionJournal, COUNTER_KEY, MAX_BYTES)?
        .ok_or_else(|| invalid("Checkpoint fence allocation counter is missing"))?;
    if counter.0 < owner.0.generation {
        return Err(invalid("Checkpoint fence allocation is behind its owner"));
    }
    if current(tx)?.as_ref() == Some(owner) && counter.0 != owner.0.generation {
        return Err(invalid(
            "Checkpoint writer fence is from an older allocation",
        ));
    }
    Ok(())
}
pub(in crate::core) fn release(tx: &WriteTx<'_>, owner: &Fence) -> Result<()> {
    require_owner(tx, owner)?;
    tx.remove_raw(Table::CompactionJournal, KEY)
}

/// Presence can only deny mutation. Only an authenticated exact owner can bypass it.
/// Standalone CAS databases have no metadata journal and cannot host a shadow.
pub(super) fn require_unfenced(tx: &KvReadTx) -> Result<()> {
    let table = match tx.open_table(Table::CompactionJournal.definition()) {
        Ok(table) => table,
        Err(KvTableError::TableDoesNotExist(_)) => return Ok(()),
        Err(error) => return Err(db_error(error)),
    };
    if table
        .get(KEY)
        .inspect(|row| crate::core::work_metrics::cas_point(row.is_some()))
        .map_err(db_error)?
        .is_some()
    {
        return Err(Error::Locked(
            "Checkpoint materialization is in progress; resume or abort its shadow".into(),
        ));
    }
    Ok(())
}

pub(super) fn require_unfenced_writer(tx: &KvWriteTx) -> Result<()> {
    if tx
        .open_table(Table::CompactionJournal.definition())
        .map_err(db_error)?
        .get(KEY)
        .inspect(|row| crate::core::work_metrics::metadata_point(row.is_some()))
        .map_err(db_error)?
        .is_some()
    {
        return Err(Error::Locked(
            "Checkpoint materialization is in progress; resume or abort its shadow".into(),
        ));
    }
    Ok(())
}
