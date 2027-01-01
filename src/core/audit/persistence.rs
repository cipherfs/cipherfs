//! Sealed audit outbox primitives shared by business transactions and the worker.
use super::{
    AuditCommitReceipt, AuditCommitState, AuditConfig, AuditCountAccuracy, AuditDeliveryState,
    AuditEvent, AuditEventKind, AuditFailure, AuditId, AuditResult,
};
use crate::core::storage::kv::KvDatabase;
use crate::core::storage::local_crypto::LocalCrypto;
use crate::core::storage::metadata_store::{ReadTx, Table, TxRead, WriteTx};
use crate::core::wire::{WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;
use std::sync::Arc;

pub(in crate::core) const CURSOR_KEY: &[u8] = &[0];
pub(in crate::core) const PREPARED_KEY: &[u8] = &[2];

pub(in crate::core) const PENDING_PREFIX: u8 = 1;
pub(in crate::core) const SPOOL_PREFIX: u8 = 4;

macro_rules! local_value {
    ($($ty:ident),*) => { $(impl WireValue for pb::$ty {
        fn encode_wire(&self) -> Result<Vec<u8>> { Ok(self.encode_to_vec()) }
        fn decode_wire(bytes: &[u8]) -> Result<Self> {
            let value: Self = crate::core::wire::decode_message(bytes)?;
            if value.encode_to_vec() != bytes { return Err(Error::Corrupted("Noncanonical local audit record".into())); }
            Ok(value)
        }
    })* };
}
local_value!(
    LocalAuditCursor,
    LocalAuditPending,
    LocalAuditPrepared,
    LocalAuditSpool
);

pub(in crate::core) fn unavailable(
    operation_id: Option<AuditId>,
    committed: Option<AuditCommitReceipt>,
) -> Error {
    Error::AuditUnavailable(Box::new(AuditFailure {
        operation_id,
        committed,
    }))
}
pub(in crate::core) fn pending_key(id: AuditId) -> [u8; 17] {
    let mut key = [PENDING_PREFIX; 17];
    key[1..].copy_from_slice(&id.0);
    key
}
pub(in crate::core) fn spool_key(seq: u64) -> [u8; 9] {
    let mut key = [SPOOL_PREFIX; 9];
    key[1..].copy_from_slice(&seq.to_be_bytes());
    key
}
pub(in crate::core) fn cursor(tx: &impl TxRead) -> Result<pb::LocalAuditCursor> {
    let cursor: pb::LocalAuditCursor = tx
        .get_sealed(Table::AuditCursor, CURSOR_KEY)?
        .unwrap_or_default();
    let empty = cursor.outbox_length_bytes == 0;
    if cursor.outbox_payload_bytes > cursor.outbox_length_bytes
        || empty != (cursor.outbox_payload_bytes == 0)
        || empty != cursor.oldest_outbox_event_epoch_ms.is_none()
    {
        return Err(Error::Corrupted(
            "Audit outbox payload accounting differs".into(),
        ));
    }
    Ok(cursor)
}
fn total(c: &pb::LocalAuditCursor) -> u64 {
    c.outbox_length_bytes
        .saturating_add(c.spool_length_bytes)
        .saturating_add(c.reserved_length_bytes)
}
fn next_event(
    _tx: &WriteTx<'_>,
    c: &mut pb::LocalAuditCursor,
    event: &mut AuditEvent,
    limit: u64,
) -> Result<u64> {
    event.sequence = c
        .last_event_sequence
        .checked_add(1)
        .ok_or_else(|| unavailable(Some(event.operation_id), None))?;
    let bytes = event.encode_wire()?;
    // Budget includes encrypted row overhead and the immutable segment framing.
    let charged = (bytes.len() as u64)
        .checked_add(512)
        .ok_or_else(|| unavailable(Some(event.operation_id), None))?;
    if bytes.len() as u64 > limit {
        return Err(unavailable(Some(event.operation_id), None));
    }
    c.oldest_outbox_event_epoch_ms
        .get_or_insert(event.recorded_at_epoch_ms);
    c.outbox_payload_bytes = c
        .outbox_payload_bytes
        .checked_add(bytes.len() as u64 + 16)
        .ok_or_else(|| unavailable(Some(event.operation_id), None))?;
    c.last_event_sequence = event.sequence;
    c.outbox_length_bytes = c
        .outbox_length_bytes
        .checked_add(charged)
        .ok_or_else(|| unavailable(Some(event.operation_id), None))?;
    Ok(charged)
}

/// Persist a durable start and its future finish/commit capacity in one transaction.
pub(in crate::core) fn start(
    tx: &WriteTx<'_>,
    config: &AuditConfig,
    mut event: AuditEvent,
) -> Result<AuditEvent> {
    if event.event_kind != AuditEventKind::OperationStarted {
        return Err(Error::Corrupted("Invalid audit start".into()));
    }
    if let Some(pending) = tx
        .get_sealed::<pb::LocalAuditPending>(Table::AuditCursor, &pending_key(event.operation_id))?
    {
        return AuditEvent::decode_wire(&pending.event);
    }
    let mut c = cursor(tx)?;
    let reserve = 3 * (config.event_max_bytes + 512);
    next_event(tx, &mut c, &mut event, config.event_max_bytes)?;
    c.reserved_length_bytes = c
        .reserved_length_bytes
        .checked_add(reserve)
        .ok_or_else(|| unavailable(Some(event.operation_id), None))?;
    if total(&c).saturating_add(2 * config.segment_max_bytes) > config.spool_max_bytes {
        return Err(unavailable(Some(event.operation_id), None));
    }
    let pending = pb::LocalAuditPending {
        event: event.encode_wire()?,
        reserved_length_bytes: reserve,
        commit_count: 0,
        committed_file_id: None,
        committed_version_id: None,
        committed_local_only: None,
        committed_version_size_bytes: None,
    };
    c.pending_operations_count = c
        .pending_operations_count
        .checked_add(1)
        .ok_or_else(|| unavailable(Some(event.operation_id), None))?;
    tx.put_sealed(
        Table::AuditCursor,
        &pending_key(event.operation_id),
        &pending,
    )?;
    tx.put_sealed(Table::AuditOutbox, &event.sequence.to_be_bytes(), &event)?;
    tx.put_sealed(Table::AuditCursor, CURSOR_KEY, &c)?;
    Ok(event)
}

/// Append a fact using capacity already reserved for its logical operation.
fn append_reserved(
    tx: &WriteTx<'_>,
    config: &AuditConfig,
    mut event: AuditEvent,
    finish: bool,
    count_commit: bool,
) -> Result<AuditEvent> {
    let key = pending_key(event.operation_id);
    let mut pending: pb::LocalAuditPending = tx
        .get_sealed(Table::AuditCursor, &key)?
        .ok_or_else(|| unavailable(Some(event.operation_id), None))?;
    let mut c = cursor(tx)?;
    let charged = next_event(tx, &mut c, &mut event, config.event_max_bytes)?;
    let consumed = pending.reserved_length_bytes.min(charged);
    pending.reserved_length_bytes -= consumed;
    c.reserved_length_bytes = c
        .reserved_length_bytes
        .checked_sub(consumed)
        .ok_or_else(|| Error::Corrupted("Invalid audit reservation accounting".into()))?;
    if !finish {
        if count_commit {
            pending.commit_count = pending
                .commit_count
                .checked_add(1)
                .ok_or_else(|| unavailable(Some(event.operation_id), None))?;
        }
        // Keep at least one complete finish event reserved after every subcommit.
        let needed = (config.event_max_bytes + 512).saturating_sub(pending.reserved_length_bytes);
        pending.reserved_length_bytes += needed;
        c.reserved_length_bytes += needed;
        if event.event_kind == AuditEventKind::OperationCommitted {
            pending.committed_file_id = event.file_id.map(|v| v.0.to_vec());
            pending.committed_version_id = event.version_id.map(|v| v.0.to_vec());
            pending.committed_local_only = None;
            pending.committed_version_size_bytes = event.version_size_bytes;
        }
        pending.event = event.encode_wire()?;
    } else {
        c.reserved_length_bytes = c
            .reserved_length_bytes
            .checked_sub(pending.reserved_length_bytes)
            .ok_or_else(|| Error::Corrupted("Invalid audit reservation accounting".into()))?;
        c.pending_operations_count = c
            .pending_operations_count
            .checked_sub(1)
            .ok_or_else(|| Error::Corrupted("Invalid pending audit operation count".into()))?;
    }
    if total(&c).saturating_add(2 * config.segment_max_bytes) > config.spool_max_bytes {
        return Err(unavailable(Some(event.operation_id), receipt(&pending)?));
    }
    if finish {
        tx.remove_raw(Table::AuditCursor, &key)?;
    } else {
        tx.put_sealed(Table::AuditCursor, &key, &pending)?;
    }
    tx.put_sealed(Table::AuditOutbox, &event.sequence.to_be_bytes(), &event)?;
    tx.put_sealed(Table::AuditCursor, CURSOR_KEY, &c)?;
    Ok(event)
}
pub(in crate::core) fn receipt(
    pending: &pb::LocalAuditPending,
) -> Result<Option<AuditCommitReceipt>> {
    if pending.commit_count == 0 {
        return Ok(None);
    }
    Ok(Some(AuditCommitReceipt {
        file_id: pending
            .committed_file_id
            .as_ref()
            .map(|v| crate::core::helpers::try_bytes_into(v).map(crate::core::FileId))
            .transpose()?,
        version_id: pending
            .committed_version_id
            .as_ref()
            .map(|v| crate::core::helpers::try_bytes_into(v).map(crate::core::VersionId))
            .transpose()?,
        commit_count: pending.commit_count,
        local_only: pending.committed_local_only,
    }))
}
/// Must run inside the exact business redb transaction, before its commit.
pub(in crate::core) fn committed(
    tx: &WriteTx<'_>,
    config: &AuditConfig,
    mut event: AuditEvent,
) -> Result<AuditEvent> {
    event.event_kind = AuditEventKind::OperationCommitted;
    event.commit_state = AuditCommitState::Committed;
    event.result = AuditResult::Succeeded;
    event.delivery_state = AuditDeliveryState::NotStarted;
    append_reserved(tx, config, event, false, true)
}
/// A required read finishes here before its public success is returned.
pub(in crate::core) fn finish(
    tx: &WriteTx<'_>,
    config: &AuditConfig,
    mut event: AuditEvent,
) -> Result<AuditEvent> {
    let pending: pb::LocalAuditPending = tx
        .get_sealed(Table::AuditCursor, &pending_key(event.operation_id))?
        .ok_or_else(|| unavailable(Some(event.operation_id), None))?;
    if let Some(committed) = receipt(&pending)? {
        event.commit_state = AuditCommitState::Committed;
        if event.file_id.is_none() {
            event.file_id = committed.file_id;
        }
        if event.version_id.is_none() {
            event.version_id = committed.version_id;
        }
    }
    event.event_kind = AuditEventKind::OperationFinished;
    append_reserved(tx, config, event, true, false)
}
/// Persist business completion while retaining a final software-return decision.
pub(in crate::core) fn finish_pending_return(
    tx: &WriteTx<'_>,
    config: &AuditConfig,
    event: AuditEvent,
) -> Result<AuditEvent> {
    append_reserved(tx, config, event, false, false)
}
/// Close the pending return at its observed software boundary.
pub(in crate::core) fn returned(
    tx: &WriteTx<'_>,
    config: &AuditConfig,
    event: AuditEvent,
) -> Result<AuditEvent> {
    append_reserved(tx, config, event, true, false)
}
/// Recover only observed commitment. No fabricated success, output or duration.
pub(in crate::core) fn recover(
    tx: &WriteTx<'_>,
    config: &AuditConfig,
    now_ms: u64,
    limit: usize,
) -> Result<usize> {
    let rows = tx.range_raw(
        Table::AuditCursor,
        &[PENDING_PREFIX],
        Some(&[PENDING_PREFIX + 1]),
        limit,
    )?;
    let count = rows.len();
    for (key, value) in rows {
        let pending: pb::LocalAuditPending = tx.open_sealed(Table::AuditCursor, &key, &value)?;
        let mut event = AuditEvent::decode_wire(&pending.event)?;
        event.event_id = AuditId::random()?;
        event.event_kind = AuditEventKind::OperationRecovered;
        event.recorded_at_epoch_ms = now_ms;
        event.duration_ms = 0;
        if let Some(receipt) = receipt(&pending)? {
            event.file_id = receipt.file_id;
            event.version_id = receipt.version_id;
            event.version_size_bytes = pending.committed_version_size_bytes;
        }
        event.result = AuditResult::InterruptedUnknown;
        event.commit_state = if pending.commit_count > 0 {
            AuditCommitState::Committed
        } else {
            AuditCommitState::Unknown
        };
        event.input_bytes = None;
        event.output_bytes = None;
        event.result_count = None;
        event.count_accuracy = AuditCountAccuracy::Unknown;
        event.delivery_state = AuditDeliveryState::Unknown;
        event.error_code = None;
        append_reserved(tx, config, event, true, false)?;
    }
    Ok(count)
}

/// Idempotent volatile-denial window persistence across a timed-out caller retry.
pub(in crate::core) fn summary(
    tx: &WriteTx<'_>,
    config: &AuditConfig,
    event: AuditEvent,
) -> Result<()> {
    let gap = match event.event_kind {
        AuditEventKind::SealedDenials => false,
        AuditEventKind::Gap => true,
        _ => return Err(Error::Corrupted("Invalid audit summary".into())),
    };
    let c = cursor(tx)?;
    let last = if gap {
        c.last_startup_gap_window_id
    } else {
        c.last_denial_window_id
    };
    if last == event.event_id.0 {
        return Ok(());
    }
    let id = event.event_id;
    standalone(tx, config, event)?;
    let mut c = cursor(tx)?;
    if gap {
        c.last_startup_gap_window_id = id.0.to_vec();
    } else {
        c.last_denial_window_id = id.0.to_vec();
    }
    tx.put_sealed(Table::AuditCursor, CURSOR_KEY, &c)
}

/// Worker-owned database access. Key guards cover cryptographic work only.
/// Redb transactions start and commit outside the key guard and outside Vault locks.
pub(in crate::core) struct AuditDatabase {
    db: Arc<KvDatabase>,
    crypto: LocalCrypto,
}
impl AuditDatabase {
    pub(in crate::core) fn new(db: Arc<KvDatabase>, local_key: &[u8; 32]) -> Result<Self> {
        Ok(Self {
            db,
            crypto: LocalCrypto::derive_audit(local_key)?,
        })
    }
    pub(in crate::core) fn transaction<T>(
        &self,
        f: impl FnOnce(&WriteTx<'_>) -> Result<T>,
    ) -> Result<T> {
        let txn = self
            .db
            .begin_write()
            .inspect(|_| {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::AuditWriteTransaction,
                    1,
                )
            })
            .map_err(|_| unavailable(None, None))?;
        let tx = WriteTx::audit_transaction(txn, &self.crypto);
        let value = f(&tx)?;
        tx.commit_audit().map_err(|_| unavailable(None, None))?;
        Ok(value)
    }
    pub(in crate::core) fn read<T>(&self, f: impl FnOnce(&ReadTx<'_>) -> Result<T>) -> Result<T> {
        let txn = self.db.begin_read().map_err(|_| unavailable(None, None))?;
        f(&ReadTx::audit_transaction(txn, &self.crypto))
    }
    pub(in crate::core) fn revoke(&self) {
        self.crypto.revoke_audit();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::audit::{AuditActor, AuditOperation};
    use crate::core::storage::MetadataStore;
    use crate::core::{DeviceId, FileId, VersionId};
    #[test]
    fn audit_commit_fact_rolls_back_with_business_and_recovers_only_proven_commit() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let mut db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        db.unlock(&[2; 32], false)?;
        let backend = AuditDatabase::new(db.db.clone(), &[2; 32])?;
        let config = AuditConfig::default();
        let event = backend.transaction(|tx| {
            start(
                tx,
                &config,
                AuditEvent::started(
                    AuditActor::local(DeviceId([1; 32])),
                    AuditOperation::Write,
                    42,
                )?,
            )
        })?;
        let mut fact = event.clone();
        fact.event_id = AuditId::random()?;
        fact.file_id = Some(FileId([3; 16]));
        fact.version_id = Some(VersionId([4; 32]));
        let rollback: Result<()> = backend.transaction(|tx| {
            tx.put_sealed(Table::Settings, b"business", &7u64)?;
            committed(tx, &config, fact.clone())?;
            Err(Error::Aborted)
        });
        assert!(matches!(rollback, Err(Error::Aborted)));
        assert!(
            db.read()?
                .get_sealed::<u64>(Table::Settings, b"business")?
                .is_none()
        );
        backend.transaction(|tx| {
            let pending: pb::LocalAuditPending = tx
                .get_sealed(Table::AuditCursor, &pending_key(event.operation_id))?
                .ok_or(Error::Aborted)?;
            assert_eq!(pending.commit_count, 0);
            Ok(())
        })?;
        backend.transaction(|tx| {
            tx.put_sealed(Table::Settings, b"business", &7u64)?;
            committed(tx, &config, fact)?;
            Ok(())
        })?;
        assert_eq!(
            db.read()?.get_sealed::<u64>(Table::Settings, b"business")?,
            Some(7)
        );
        assert_eq!(backend.transaction(|tx| recover(tx, &config, 100, 128))?, 1);
        let events = db.read()?.all_sealed::<AuditEvent>(Table::AuditOutbox)?;
        assert_eq!(events.len(), 3);
        let recovered = &events[2].1;
        assert_eq!(recovered.event_kind, AuditEventKind::OperationRecovered);
        assert_eq!(recovered.result, AuditResult::InterruptedUnknown);
        assert_eq!(recovered.commit_state, AuditCommitState::Committed);
        assert_eq!(recovered.version_id, Some(VersionId([4; 32])));
        assert_eq!(recovered.output_bytes, None);
        assert_eq!(backend.transaction(|tx| recover(tx, &config, 200, 128))?, 0);
        backend.revoke();
        assert!(
            backend
                .transaction(|tx| tx.put_sealed(Table::Settings, b"after-seal", &1u64))
                .is_err()
        );
        Ok(())
    }
    #[test]
    fn durable_start_reserves_finish_and_budget_failure_never_starts_business() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        let backend = AuditDatabase::new(db.db.clone(), &[2; 32])?;
        let config = AuditConfig {
            event_max_bytes: 512,
            queue_max_bytes: 2048,
            segment_max_bytes: 1024,
            spool_max_bytes: 6144,
            spool_warn_bytes: 5000,
            ..AuditConfig::default()
        };
        config.validate()?;
        let template = || {
            AuditEvent::started(
                AuditActor::local(DeviceId([1; 32])),
                AuditOperation::Read,
                42,
            )
        };
        let event = backend.transaction(|tx| start(tx, &config, template()?))?;
        assert!(
            backend
                .transaction(|tx| start(tx, &config, template()?))
                .is_err()
        );
        let mut end = event;
        end.event_id = AuditId::random()?;
        end.result = AuditResult::Succeeded;
        end.output_bytes = Some(17);
        end.count_accuracy = AuditCountAccuracy::ExactAtBoundary;
        backend.transaction(|tx| finish(tx, &config, end))?;
        let c = backend.transaction(|tx| cursor(tx))?;
        assert_eq!(c.last_event_sequence, 2);
        assert_eq!(c.reserved_length_bytes, 0);
        Ok(())
    }
}

/// Standalone explicit loss/denial summaries have no fabricated business attempt.
pub(in crate::core) fn standalone(
    tx: &WriteTx<'_>,
    config: &AuditConfig,
    mut event: AuditEvent,
) -> Result<()> {
    if !matches!(
        event.event_kind,
        AuditEventKind::Gap | AuditEventKind::SealedDenials | AuditEventKind::OperationProgress
    ) {
        return Err(Error::Corrupted("Invalid standalone audit event".into()));
    }
    let mut c = cursor(tx)?;
    next_event(tx, &mut c, &mut event, config.event_max_bytes)?;
    if total(&c).saturating_add(2 * config.segment_max_bytes) > config.spool_max_bytes {
        return Err(unavailable(Some(event.operation_id), None));
    }
    tx.put_sealed(Table::AuditOutbox, &event.sequence.to_be_bytes(), &event)?;
    tx.put_sealed(Table::AuditCursor, CURSOR_KEY, &c)
}

/// A completed best-effort mount summary. It had no pending start or commit, so it
/// consumes no reservation; anything else must take the ordinary attempt path.
pub(in crate::core) fn coalesced(
    tx: &WriteTx<'_>,
    config: &AuditConfig,
    event: AuditEvent,
) -> Result<()> {
    if event.event_kind != AuditEventKind::OperationFinished
        || event.result != AuditResult::Succeeded
        || event.commit_state != AuditCommitState::None
        || event.operation_layer != super::AuditOperationLayer::Frontend
    {
        return Err(Error::Corrupted("Invalid coalesced audit event".into()));
    }
    let mut event = event;
    let mut c = cursor(tx)?;
    next_event(tx, &mut c, &mut event, config.event_max_bytes)?;
    if total(&c).saturating_add(2 * config.segment_max_bytes) > config.spool_max_bytes {
        return Err(unavailable(Some(event.operation_id), None));
    }
    tx.put_sealed(Table::AuditOutbox, &event.sequence.to_be_bytes(), &event)?;
    tx.put_sealed(Table::AuditCursor, CURSOR_KEY, &c)
}

/// Another file fact in the same business transaction does not increment its count.
pub(in crate::core) fn additional_committed(
    tx: &WriteTx<'_>,
    config: &AuditConfig,
    mut event: AuditEvent,
) -> Result<AuditEvent> {
    event.event_kind = AuditEventKind::OperationCommitted;
    event.commit_state = AuditCommitState::Committed;
    event.result = AuditResult::Succeeded;
    event.delivery_state = AuditDeliveryState::NotStarted;
    append_reserved(tx, config, event, false, false)
}

/// Stage the operation's authoritative receipt in the same exact business transaction.
pub(in crate::core) fn set_receipt(
    tx: &WriteTx<'_>,
    operation: AuditId,
    receipt: &AuditCommitReceipt,
    size: Option<u64>,
) -> Result<()> {
    let key = pending_key(operation);
    let mut pending: pb::LocalAuditPending = tx
        .get_sealed(Table::AuditCursor, &key)?
        .ok_or_else(|| unavailable(Some(operation), None))?;
    pending.committed_file_id = receipt.file_id.map(|v| v.0.to_vec());
    pending.committed_version_id = receipt.version_id.map(|v| v.0.to_vec());
    pending.committed_local_only = receipt.local_only;
    pending.committed_version_size_bytes = size;
    tx.put_sealed(Table::AuditCursor, &key, &pending)
}
