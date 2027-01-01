//! Atomic, resumable logical retirement closure after native publication.
use super::*;
use crate::core::storage::{metadata_store::WriteTx, retirement_work};

const PREFIX: &[u8] = b"checkpoint-maintenance/v1/";
const MAX_BYTES: usize = 1024;
const CLEANUP_PENDING: &[u8] = b"checkpoint-local-cleanup/v1";
const COMPACTION_PENDING: &[u8] = b"checkpoint-local-compaction/v1";
const CARRIER_COMPACTION_CURSOR: &[u8] = b"checkpoint-carrier-compaction/v1";
const COMPACT_CARRIER_ROWS: usize = 256;
const CLEANUP_GENERATION_ROWS: u32 = 4096;

pub(super) fn schedule_cleanup(tx: &WriteTx<'_>, name: ObjectName) -> Result<()> {
    if tx
        .get_raw(Table::CompactionJournal, CLEANUP_PENDING)?
        .is_some()
    {
        return Err(Error::Locked(
            "A published checkpoint still awaits local cleanup".into(),
        ));
    }
    tx.put_sealed(Table::CompactionJournal, CLEANUP_PENDING, &name.to_string())
}

pub(super) fn schedule_generation_compaction(tx: &WriteTx<'_>) -> Result<()> {
    // Bootstrap cleanup schedules compaction after carrier compaction as well.
    if tx
        .get_raw(Table::CompactionJournal, CLEANUP_PENDING)?
        .is_none()
    {
        tx.put_plain(Table::CompactionJournal, COMPACTION_PENDING, &())?;
    }
    Ok(())
}

/// Local retirement-drain acknowledgement at one recorded source/time boundary.
/// Completion does not authorize physical deletion or cover later ordinary work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointMaintenanceProgress {
    /// Exact published local generation.
    pub generation: u64,
    /// No logical retirement work was due at the acknowledged observation.
    pub complete: bool,
    /// Captured time advanced only by durable retirement observation floors.
    pub evaluation_time_epoch_ms: u64,
    /// Local author, bound even before that device has any ordinary source.
    pub local_device: DeviceId,
    /// Own frontier at acknowledgement, absent before the first local source.
    pub last_local_source: Option<SegmentRef>,
}
struct Receipt(pb::LocalCheckpointMaintenance);
impl WireValue for Receipt {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        let name = ObjectName::parse_checked(&self.0.manifest_object_name)?;
        digest(name)?;
        let source = source(self)?;
        let local_device = DeviceId(crate::core::helpers::try_bytes_into(&self.0.local_device)?);
        if self.0.generation == 0 || source.is_some_and(|s| s.device != local_device) {
            return Err(invalid("Invalid checkpoint maintenance acknowledgement"));
        }
        let bytes = self.0.encode_to_vec();
        if bytes.len() > MAX_BYTES {
            return Err(invalid(
                "Checkpoint maintenance acknowledgement exceeds its bound",
            ));
        }
        Ok(bytes)
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(invalid(
                "Checkpoint maintenance acknowledgement exceeds its bound",
            ));
        }
        let p = Self(canonical(bytes)?);
        p.encode_wire()?;
        Ok(p)
    }
}
fn key(name: ObjectName) -> Result<Vec<u8>> {
    Ok([PREFIX, &digest(name)?].concat())
}
fn source(p: &Receipt) -> Result<Option<SegmentRef>> {
    if p.0.last_local_source.is_empty() {
        return Ok(None);
    }
    values::segment_ref_from_proto(&canonical::<public::SegmentRef>(&p.0.last_local_source)?)
        .map(Some)
}
fn encoded_source(source: Option<SegmentRef>) -> Vec<u8> {
    source
        .map(|s| values::segment_ref_to_proto(&s).encode_to_vec())
        .unwrap_or_default()
}
fn own_frontier(tx: &impl TxRead, own: DeviceId) -> Result<Option<SegmentRef>> {
    Ok(tx.frontier(&own)?.map(|f| SegmentRef {
        device: own,
        seq: f.seq,
        hash: f.hash,
    }))
}
fn load(tx: &impl TxRead, name: ObjectName, row: &Registration) -> Result<Receipt> {
    if !row.0.published {
        return Err(Error::InvalidConfig(
            "Checkpoint maintenance requires native publication".into(),
        ));
    }
    let p: Receipt = tx
        .get_sealed_bounded(Table::CompactionJournal, &key(name)?, MAX_BYTES)?
        .ok_or_else(|| invalid("Published checkpoint maintenance acknowledgement is missing"))?;
    if p.0.manifest_object_name != name.to_string() || p.0.generation != row.fence()?.0.generation {
        return Err(invalid("Checkpoint maintenance publication differs"));
    }
    if let Some(last) = source(&p)? {
        if tx.segment_hash(&last.device, last.seq)? != Some(last.hash) {
            return Err(invalid(
                "Checkpoint maintenance acknowledged source hash differs",
            ));
        }
    }
    Ok(p)
}
fn progress(p: &Receipt) -> Result<CheckpointMaintenanceProgress> {
    Ok(CheckpointMaintenanceProgress {
        generation: p.0.generation,
        complete: p.0.complete,
        evaluation_time_epoch_ms: p.0.evaluation_time_epoch_ms,
        local_device: DeviceId(crate::core::helpers::try_bytes_into(&p.0.local_device)?),
        last_local_source: source(p)?,
    })
}

pub(super) fn initialize(
    tx: &WriteTx<'_>,
    name: ObjectName,
    row: &Registration,
    own: DeviceId,
    evaluation_time_epoch_ms: u64,
) -> Result<()> {
    if tx
        .get_raw_prefix(Table::CompactionJournal, &key(name)?, 0)?
        .is_some()
    {
        return Err(invalid(
            "Unpublished checkpoint already has maintenance progress",
        ));
    }
    let now = retirement_work::observed_time(tx, evaluation_time_epoch_ms)?;
    let p = Receipt(pb::LocalCheckpointMaintenance {
        manifest_object_name: name.to_string(),
        generation: row.fence()?.0.generation,
        complete: !retirement_work::has_due(tx, now)?,
        evaluation_time_epoch_ms: now,
        last_local_source: encoded_source(own_frontier(tx, own)?),
        local_device: own.0.to_vec(),
    });
    tx.put_sealed(Table::CompactionJournal, &key(name)?, &p)
}
pub(super) fn check(tx: &impl TxRead, name: ObjectName, row: &Registration) -> Result<()> {
    load(tx, name, row).map(drop)
}

impl Vault {
    // A published generation and its cleanup intent share one durable commit.
    // The individual retirement phases are independently restartable.
    pub(crate) fn resume_checkpoint_local_cleanup(&self) -> Result<bool> {
        let name = {
            let inner = self.lock_inner()?;
            let tx = inner.db.read()?;
            let pending: Option<String> =
                tx.get_sealed_bounded(Table::CompactionJournal, CLEANUP_PENDING, MAX_BYTES)?;
            pending
                .as_deref()
                .map(ObjectName::parse_checked)
                .transpose()?
        };
        let Some(name) = name else {
            return Ok(false);
        };
        while !self.reclaim_checkpoint_import(name)? {}
        while !self.reclaim_checkpoint_shadow(name)? {}
        while !self.reclaim_checkpoint_generation(CLEANUP_GENERATION_ROWS)? {}

        while !self.compact_checkpoint_carriers(name)? {}

        let inner = self.lock_inner()?;
        super::super::reclaim_checkpoint_shards(&inner, &self.path, name)?;
        super::super::super::bootstrap::reclaim_registered_manifest(&inner, &self.path, name)?;
        let tx = inner.db.write()?;
        let pending: Option<String> =
            tx.get_sealed_bounded(Table::CompactionJournal, CLEANUP_PENDING, MAX_BYTES)?;
        if pending.as_deref() == Some(name.to_string().as_str()) {
            tx.put_plain(Table::CompactionJournal, COMPACTION_PENDING, &())?;
            tx.remove_raw(Table::CompactionJournal, CARRIER_COMPACTION_CURSOR)?;
            tx.remove_raw(Table::CompactionJournal, CLEANUP_PENDING)?;
            tx.commit()?;
        }
        Ok(true)
    }

    fn compact_checkpoint_carriers(&self, name: ObjectName) -> Result<bool> {
        let inner = self.lock_inner()?;
        let tx = inner.db.write()?;
        let pending: Option<String> =
            tx.get_sealed_bounded(Table::CompactionJournal, CLEANUP_PENDING, MAX_BYTES)?;
        if pending.as_deref() != Some(name.to_string().as_str()) {
            return Ok(true);
        }
        let cursor: Option<Vec<u8>> = tx.get_sealed_bounded(
            Table::CompactionJournal,
            CARRIER_COMPACTION_CURSOR,
            MAX_BYTES,
        )?;
        if cursor.as_ref().is_some_and(Vec::is_empty) {
            return Ok(true);
        }
        let after = cursor.as_deref().unwrap_or_default();
        if !after.is_empty() && after.len() != 44 {
            return Err(invalid("Invalid checkpoint carrier compaction cursor"));
        }
        let next = crate::core::storage::checkpoint_merge::compact_carriers(
            &tx,
            after,
            COMPACT_CARRIER_ROWS,
        )?;
        let complete = next.is_none();
        tx.put_sealed(
            Table::CompactionJournal,
            CARRIER_COMPACTION_CURSOR,
            &next.unwrap_or_default(),
        )?;
        tx.commit()?;
        Ok(complete)
    }

    pub(in crate::core) fn compact_reclaimed_checkpoint(
        db: &mut crate::core::storage::metadata_store::MetadataStore,
    ) -> Result<()> {
        let pending =
            db.read()?
                .get_raw_bounded(Table::CompactionJournal, COMPACTION_PENDING, 0)?;
        if pending.is_some() {
            db.compact_private()?;
            // Generation reclamation may run under a materializing shadow's
            // fence and schedule this compaction; clear it as that owner.
            let owner = fences::current(&db.read()?)?;
            let tx = if let Some(owner) = owner {
                db.write_for_checkpoint(&owner)?
            } else {
                db.write()?
            };
            tx.remove_raw(Table::CompactionJournal, COMPACTION_PENDING)?;
            tx.commit()?;
        }
        Ok(())
    }

    /// Read the publication's durable logical maintenance acknowledgement.
    /// Later ordinary work does not invalidate a completed acknowledgement.
    pub fn checkpoint_maintenance_progress(
        &self,
        name: ObjectName,
    ) -> Result<CheckpointMaintenanceProgress> {
        let inner = self.lock_inner()?;
        let row = registered(&inner, name)?;
        progress(&load(&inner.db.read()?, name, &row)?)
    }

    /// Advance one bounded logical retirement batch after native publication.
    /// The ordinary signed rejection factory, its effects and this progress share
    /// one transaction. Physical cache work and new policy proposals are separate.
    pub fn checkpoint_maintenance_step(
        &self,
        name: ObjectName,
    ) -> Result<CheckpointMaintenanceProgress> {
        self.audited(crate::core::audit::AuditOperation::Retire, || {
            let mut inner = self.lock_inner()?;
            let row = registered(&inner, name)?;
            let mut p = load(&inner.db.read()?, name, &row)?;
            if p.0.complete {
                shadow_exit("after-checkpoint-maintenance-complete");
                return progress(&p);
            }
            let own = inner.device_id;
            if p.0.local_device.as_slice() != own.0 {
                return Err(Error::InvalidConfig(
                    "An unfinished maintenance job belongs to another local device".into(),
                ));
            }
            inner.flush_pending_records()?;
            let now =
                retirement_work::observed_time(&inner.db.read()?, p.0.evaluation_time_epoch_ms)?;
            let before = own_frontier(&inner.db.read()?, own)?;
            let expected = p.encode_wire()?;
            {
                let mut acknowledge = |tx: &WriteTx<'_>| -> Result<()> {
                    if load(tx, name, &row)?.encode_wire()? != expected {
                        return Err(Error::Locked(
                            "Checkpoint maintenance acknowledgement changed".into(),
                        ));
                    }
                    let after = own_frontier(tx, own)?;
                    let before_seq = before.map_or(0, |s| s.seq);
                    let after_seq = after.map_or(0, |s| s.seq);
                    if after_seq < before_seq || (after_seq == before_seq && after != before) {
                        return Err(invalid("Maintenance local frontier changed inconsistently"));
                    }
                    p.0.evaluation_time_epoch_ms = retirement_work::observed_time(tx, now)?;
                    p.0.last_local_source = encoded_source(after);
                    p.0.complete = !retirement_work::has_due(tx, p.0.evaluation_time_epoch_ms)?;
                    tx.put_sealed(Table::CompactionJournal, &key(name)?, &p)?;
                    shadow_exit("before-checkpoint-maintenance-commit");
                    Ok(())
                };
                inner.commit_checkpoint_retirement_maintenance(now, &mut acknowledge)?;
            }
            shadow_exit("after-checkpoint-maintenance-step");
            if p.0.complete {
                shadow_exit("after-checkpoint-maintenance-complete");
            }
            progress(&p)
        })
    }
}
