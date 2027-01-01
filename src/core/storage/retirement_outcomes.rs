//! Mandatory local target edge slots for retirement proposals.
use super::metadata_store::{Table, TxRead};
use crate::core::index::{RetirementId, VersionId};
use crate::core::wire::WireValue;
use crate::core::{Error, Result};
use prost::Message;

#[derive(Clone, Copy)]
pub(in crate::core) struct Slot(pub(in crate::core) bool);
impl WireValue for Slot {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(
            crate::core::wire::metadata_generated::LocalRetirementTarget { rejected: self.0 }
                .encode_to_vec(),
        )
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let row: crate::core::wire::metadata_generated::LocalRetirementTarget =
            crate::core::wire::decode_message(bytes)?;
        Ok(Self(row.rejected))
    }
}

fn error(message: &str) -> Error {
    Error::Corrupted(message.into())
}
pub(super) fn key(id: &RetirementId, target: &VersionId) -> [u8; 64] {
    let mut key = [0; 64];
    key[..32].copy_from_slice(&target.0);
    key[32..].copy_from_slice(&id.0);
    key
}
pub(super) fn open_slot(tx: &impl TxRead, key: &[u8], sealed: &[u8]) -> Result<Slot> {
    if key.len() != 64 || sealed.len() > 128 {
        return Err(error("Invalid retirement target slot physical shape"));
    }
    Slot::decode_wire(&tx.crypto().open(Table::RetireTargets.name(), key, sealed)?)
}
pub(super) fn read_slot(tx: &impl TxRead, key: &[u8]) -> Result<Option<Slot>> {
    tx.get_raw_bounded(Table::RetireTargets, key, 128)?
        .map(|sealed| open_slot(tx, key, &sealed))
        .transpose()
}
pub(super) fn contains(tx: &impl TxRead, id: &RetirementId, target: &VersionId) -> Result<bool> {
    Ok(read_slot(tx, &key(id, target))?
        .ok_or_else(|| error("Missing mandatory retirement target slot"))?
        .0)
}
