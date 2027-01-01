//! The local state of the reclamation plans this device executes.
use super::metadata_store::{Table, TxRead, WriteTx};
use crate::core::StoreId;
use crate::core::wire::{WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;

/// Where an executor stands on one plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReclaimPhase {
    /// Ready, and waiting for the lower bound.
    Waiting,
    /// Deleting the names of the plan.
    Deleting,
    /// Every name is gone; the pack prefix is listed and the completion published.
    Confirming,
    /// This reclaimer verified absence by listing the store.
    Completed,
}

impl ReclaimPhase {
    fn code(self) -> u32 {
        match self {
            Self::Waiting => 0,
            Self::Deleting => 1,
            Self::Confirming => 2,
            Self::Completed => 3,
        }
    }

    fn from_code(code: u32) -> Result<Self> {
        Ok(match code {
            0 => Self::Waiting,
            1 => Self::Deleting,
            2 => Self::Confirming,
            3 => Self::Completed,
            _ => return Err(invalid("Unknown reclaim task phase")),
        })
    }
}

/// One row of `reclaim_tasks`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::core) struct TaskRow {
    /// The executor's clock when it first found the plan ready.
    pub(in crate::core) ready_epoch_ms: u64,
    /// Names in page order known to be gone.
    pub(in crate::core) cursor: u64,
    pub(in crate::core) phase: ReclaimPhase,
    /// Text of the last refused delete.
    pub(in crate::core) last_refusal: Option<String>,
}

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}

impl WireValue for pb::LocalReclaimTask {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        ReclaimPhase::from_code(self.phase)?;
        if self.ready_epoch_ms == 0 {
            return Err(invalid("A reclaim task has no ready time"));
        }
        Ok(self.encode_to_vec())
    }

    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value: Self = crate::core::wire::decode_message(bytes)?;
        if value.encode_wire()? != bytes {
            return Err(invalid("Noncanonical reclaim task"));
        }
        Ok(value)
    }
}

fn key(plan: &[u8; 32], store: &StoreId) -> Vec<u8> {
    [plan.as_slice(), store.0.as_slice()].concat()
}

fn row_from_proto(row: &pb::LocalReclaimTask) -> Result<TaskRow> {
    Ok(TaskRow {
        ready_epoch_ms: row.ready_epoch_ms,
        cursor: row.cursor,
        phase: ReclaimPhase::from_code(row.phase)?,
        last_refusal: (!row.last_refusal.is_empty()).then(|| row.last_refusal.clone()),
    })
}

/// The task of a plan in a store, if this device has found it ready.
pub(in crate::core) fn get(
    tx: &(impl TxRead + ?Sized),
    plan: &[u8; 32],
    store: &StoreId,
) -> Result<Option<TaskRow>> {
    if !tx.table_exists(Table::ReclaimTasks)? {
        return Ok(None);
    }
    tx.get_sealed::<pb::LocalReclaimTask>(Table::ReclaimTasks, &key(plan, store))?
        .as_ref()
        .map(row_from_proto)
        .transpose()
}

/// Write the task of a plan in a store.
pub(in crate::core) fn put(
    tx: &WriteTx<'_>,
    plan: &[u8; 32],
    store: &StoreId,
    row: &TaskRow,
) -> Result<()> {
    tx.put_sealed(
        Table::ReclaimTasks,
        &key(plan, store),
        &pb::LocalReclaimTask {
            ready_epoch_ms: row.ready_epoch_ms,
            cursor: row.cursor,
            phase: row.phase.code(),
            last_refusal: row.last_refusal.clone().unwrap_or_default(),
        },
    )
}

fn listing_key(plan: &[u8; 32], store: &StoreId) -> Vec<u8> {
    [b"reclaim-confirmed-listing/v1/".as_slice(), plan, &store.0].concat()
}

/// Whether the local task's completed phase came from a confirming listing.
pub(in crate::core) fn confirmed_listing(
    tx: &impl TxRead,
    plan: &[u8; 32],
    store: &StoreId,
) -> Result<bool> {
    Ok(tx.get_sealed::<u64>(Table::Settings, &listing_key(plan, store))? == Some(1))
}

/// Complete a local task after its own successful store listing.
pub(in crate::core) fn complete(tx: &WriteTx<'_>, plan: &[u8; 32], store: &StoreId) -> Result<()> {
    let mut row = get(tx, plan, store)?
        .ok_or_else(|| Error::NotFound("The reclamation task is not known".into()))?;
    row.phase = ReclaimPhase::Completed;
    row.last_refusal = None;
    put(tx, plan, store, &row)?;
    tx.put_sealed(Table::Settings, &listing_key(plan, store), &1u64)
}
