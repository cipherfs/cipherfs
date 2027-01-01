//! Durable per-store publication of a ready manifest's exact physical closure.

use super::*;
use crate::core::StoreId;
use crate::core::index::checkpoint_catalogue::{
    CATALOGUE_CURSOR_MAX_BYTES, CATALOGUE_DEPTH_MAX_COUNT, CatalogueWalker,
};
use crate::core::index::checkpoint_manifest::{ManifestLimits, OpenedManifest, open_manifest};

mod verify;
pub(super) use verify::check;

const JOB_PREFIX: &[u8] = b"checkpoint-export/v1/";
const RECEIPT_PREFIX: &[u8] = b"checkpoint-export-receipt/v1/";
const CONFIRM_PREFIX: &[u8] = b"checkpoint-export-confirmed/v1/";
const PENDING_MAX_COUNT: usize = CATALOGUE_DEPTH_MAX_COUNT as usize + 1;
const NAME_MAX_BYTES: usize = 512;
const JOB_MAX_BYTES: usize =
    CATALOGUE_CURSOR_MAX_BYTES + (PENDING_MAX_COUNT + 2) * (NAME_MAX_BYTES + 8) + 1024;

/// Positive acknowledgements recorded for this publication and exact store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointExportProgress {
    /// Exact original ready c/ object.
    pub manifest: ObjectName,
    /// Positively confirmed unique physical objects, including the final manifest.
    pub confirmed_object_count: u64,
    /// Sum of the positively confirmed complete physical payload lengths.
    pub confirmed_bytes: u64,
    /// The final manifest itself has been positively acknowledged.
    pub complete: bool,
}
/// One durable exact delivery. Acknowledge only after positive transport confirmation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointExportDelivery {
    /// Nonzero journal sequence; retries retain it until acknowledgement.
    pub sequence: u64,
    /// Exact physical k/ or c/ identity.
    pub name: ObjectName,
    /// Original prepared ciphertext, without regeneration.
    pub bytes: Vec<u8>,
}
/// A bounded physical export step; no checkpoint admission follows from it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckpointExportNext {
    /// One immutable object is durably staged for sending.
    Delivery(CheckpointExportDelivery),
    /// A bounded traversal step found only already confirmed physical identities.
    Advanced(CheckpointExportProgress),
    /// This publisher's exact predecessor must first complete at the same store.
    WaitingForPrevious(ObjectName),
    /// All physical objects and the final manifest have positive receipts.
    Complete(CheckpointExportProgress),
}
fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}
fn context(p: CheckpointPublicationReservation, store: StoreId) -> Vec<u8> {
    [
        p.publisher.0.as_slice(),
        &p.sequence.to_be_bytes(),
        store.0.as_slice(),
    ]
    .concat()
}
fn key(prefix: &[u8], p: CheckpointPublicationReservation, store: StoreId) -> Vec<u8> {
    [prefix, context(p, store).as_slice()].concat()
}
fn receipt_key(p: CheckpointPublicationReservation, store: StoreId, seq: u64) -> Vec<u8> {
    [key(RECEIPT_PREFIX, p, store).as_slice(), &seq.to_be_bytes()].concat()
}
fn suffix(name: ObjectName) -> Result<Vec<u8>> {
    let (kind, hash, len) = match name {
        ObjectName::CheckpointData { hash, len } => (1u8, hash, len),
        ObjectName::Checkpoint { hash, len, .. } => (2, hash, len),
        _ => return Err(invalid("Expected a checkpoint export object")),
    };
    if len == 0
        || len
            > if kind == 1 {
                SHARD_MAX_BYTES
            } else {
                crate::core::index::checkpoint_manifest::MANIFEST_MAX_BYTES
            } as u64
    {
        return Err(invalid("Checkpoint export object length is out of range"));
    }
    Ok([&[kind][..], &hash, &len.to_be_bytes()].concat())
}
fn confirmation_key(
    p: CheckpointPublicationReservation,
    store: StoreId,
    name: ObjectName,
) -> Result<Vec<u8>> {
    Ok([
        key(CONFIRM_PREFIX, p, store).as_slice(),
        suffix(name)?.as_slice(),
    ]
    .concat())
}
fn name(text: &str) -> Result<ObjectName> {
    if text.len() > NAME_MAX_BYTES {
        return Err(invalid("Checkpoint export name exceeds its bound"));
    }
    let value = ObjectName::parse_checked(text)?;
    suffix(value)?;
    if value.to_string() != text {
        return Err(invalid("Noncanonical checkpoint export name"));
    }
    Ok(value)
}
struct Job(pb::LocalCheckpointExport);
impl Job {
    fn cursor(&self) -> Result<pb::LocalCheckpointCatalogueCursor> {
        if self.0.catalogue_cursor.len() > CATALOGUE_CURSOR_MAX_BYTES {
            return Err(invalid("Export catalogue cursor exceeds its bound"));
        }
        let cursor: pb::LocalCheckpointCatalogueCursor =
            crate::core::wire::decode_message(&self.0.catalogue_cursor)?;
        if cursor.encode_to_vec() != self.0.catalogue_cursor {
            return Err(invalid("Noncanonical export catalogue cursor"));
        }
        Ok(cursor)
    }
    fn current(&self) -> Result<Option<ObjectName>> {
        self.0
            .pending_object_names
            .get(self.0.pending_index as usize)
            .map(|v| name(v))
            .transpose()
    }
    fn progress(&self) -> Result<CheckpointExportProgress> {
        Ok(CheckpointExportProgress {
            manifest: name(&self.0.manifest_object_name)?,
            confirmed_object_count: self.0.next_delivery_sequence - 1,
            confirmed_bytes: self.0.confirmed_bytes,
            complete: self.0.complete,
        })
    }
    fn validate(&self) -> Result<()> {
        let manifest = name(&self.0.manifest_object_name)?;
        if !matches!(manifest, ObjectName::Checkpoint { .. })
            || self.0.next_delivery_sequence == 0
            || self.0.pending_object_names.len() > PENDING_MAX_COUNT
            || (self.0.pending_object_names.is_empty() && self.0.pending_index != 0)
            || (!self.0.pending_object_names.is_empty()
                && self.0.pending_index as usize >= self.0.pending_object_names.len())
            || (self.0.next_delivery_sequence == 1)
                != self.0.last_acknowledged_object_name.is_none()
        {
            return Err(invalid("Invalid checkpoint export progress"));
        }
        let cursor = self.cursor()?;
        let vault = VaultId(crate::core::helpers::try_bytes_into(&cursor.vault_id)?);
        CatalogueWalker::new(
            vault,
            CatalogueReference::from_canonical_bytes(&cursor.root)?,
            limits(&cursor)?,
        )?;
        let mut unique = std::collections::BTreeSet::new();
        for text in &self.0.pending_object_names {
            let object = name(text)?;
            if !unique.insert(text)
                || (matches!(object, ObjectName::Checkpoint { .. })
                    && (object != manifest
                        || !cursor.complete
                        || self.0.pending_object_names.len() != 1))
            {
                return Err(invalid("Invalid pending checkpoint export objects"));
            }
        }
        if let Some(last) = &self.0.last_acknowledged_object_name {
            name(last)?;
        }
        if self.0.complete
            && (!cursor.complete
                || !self.0.pending_object_names.is_empty()
                || self.0.last_acknowledged_object_name.as_deref()
                    != Some(self.0.manifest_object_name.as_str()))
        {
            return Err(invalid("Completed checkpoint export differs"));
        }
        Ok(())
    }
}
impl WireValue for Job {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        self.validate()?;
        Ok(self.0.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > JOB_MAX_BYTES {
            return Err(invalid("Checkpoint export journal exceeds its bound"));
        }
        let value = Self(crate::core::wire::decode_message(bytes)?);
        if value.encode_wire()? != bytes {
            return Err(invalid("Noncanonical checkpoint export journal"));
        }
        Ok(value)
    }
}
struct Receipt(ObjectName);
impl WireValue for Receipt {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        suffix(self.0)?;
        Ok(pb::LocalCheckpointExportReceipt {
            object_name: self.0.to_string(),
        }
        .encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > NAME_MAX_BYTES + 8 {
            return Err(invalid("Export receipt exceeds its bound"));
        }
        let p: pb::LocalCheckpointExportReceipt = crate::core::wire::decode_message(bytes)?;
        let value = Self(name(&p.object_name)?);
        if value.encode_wire()? != bytes {
            return Err(invalid("Noncanonical export receipt"));
        }
        Ok(value)
    }
}
struct Confirmation(u64);
impl WireValue for Confirmation {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        if self.0 == 0 {
            return Err(invalid("Export confirmation sequence is zero"));
        }
        Ok(pb::LocalCheckpointExportConfirmation {
            delivery_sequence: self.0,
        }
        .encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 16 {
            return Err(invalid("Export confirmation exceeds its bound"));
        }
        let p: pb::LocalCheckpointExportConfirmation = crate::core::wire::decode_message(bytes)?;
        let value = Self(p.delivery_sequence);
        if value.encode_wire()? != bytes {
            return Err(invalid("Noncanonical export confirmation"));
        }
        Ok(value)
    }
}
fn limits(p: &pb::LocalCheckpointCatalogueCursor) -> Result<CatalogueLimits> {
    Ok(CatalogueLimits {
        page_max_bytes: usize::try_from(p.page_max_bytes)
            .map_err(|_| invalid("Export page budget overflow"))?,
        fanout_max_count: p.fanout_max_count as usize,
        depth_max_count: p.depth_max_count,
    })
}
fn load(
    inner: &VaultInner,
    tx: &impl TxRead,
    p: CheckpointPublicationReservation,
    store: StoreId,
) -> Result<Job> {
    check_reservation(inner, p)?;
    let job = tx
        .get_sealed::<Job>(Table::Settings, &key(JOB_PREFIX, p, store))?
        .ok_or_else(|| Error::not_found("Checkpoint export is unavailable"))?;
    if job.cursor()?.vault_id != p.vault.0
        || !matches!(name(&job.0.manifest_object_name)?, ObjectName::Checkpoint { publisher, publication_seq, .. } if publisher == p.publisher && publication_seq == p.sequence)
    {
        return Err(invalid("Checkpoint export publication context differs"));
    }
    Ok(job)
}
fn confirmed(
    tx: &impl TxRead,
    p: CheckpointPublicationReservation,
    store: StoreId,
    object: ObjectName,
    next: u64,
) -> Result<bool> {
    let Some(value) =
        tx.get_sealed::<Confirmation>(Table::Settings, &confirmation_key(p, store, object)?)?
    else {
        return Ok(false);
    };
    if value.0 >= next
        || tx
            .get_sealed::<Receipt>(Table::Settings, &receipt_key(p, store, value.0))?
            .is_none_or(|v| v.0 != object)
    {
        return Err(invalid(
            "Checkpoint export confirmation lost its ordered receipt",
        ));
    }
    Ok(true)
}
fn prepared_data(
    inner: &VaultInner,
    tx: &impl TxRead,
    path: &std::path::Path,
    p: CheckpointPublicationReservation,
    object: ObjectName,
) -> Result<Vec<u8>> {
    let row = tx.get_sealed::<PreparedObject>(Table::Settings, &p.prepared_key(object)?)?;
    let Some(row) = row else {
        let claim = opened(inner, path, p)?.manifest;
        return prepared_archive_page(inner, path, &claim, object);
    };
    if row.object()? != object {
        return Err(invalid("Checkpoint export preparation differs"));
    }
    if p.vault != inner.vault_id {
        return Err(invalid("Export data vault differs"));
    }
    spool_reclamation::read_prepared(inner, tx, path, p, &row, object)
}
fn prepared_archive_page(
    inner: &VaultInner,
    path: &std::path::Path,
    claim: &crate::core::index::checkpoint_manifest::Manifest,
    object: ObjectName,
) -> Result<Vec<u8>> {
    if !manifest::local_archives(inner, path, claim, false)?.contains(&object) {
        return Err(invalid("Checkpoint export data is not prepared"));
    }
    super::bootstrap::read(path, object)?
        .ok_or_else(|| invalid("Checkpoint archive page is not prepared"))
}
fn opened(
    inner: &VaultInner,
    path: &std::path::Path,
    p: CheckpointPublicationReservation,
) -> Result<OpenedManifest> {
    let prepared = manifest::read_ready(inner, path, p)?;
    let key = inner
        .index_keys
        .get(&p.epoch)
        .ok_or_else(|| invalid("Export manifest epoch is unavailable"))?;
    open_manifest(prepared.bytes(), key, ManifestLimits::default())
}
fn delivery(
    inner: &VaultInner,
    tx: &impl TxRead,
    path: &std::path::Path,
    p: CheckpointPublicationReservation,
    job: &Job,
) -> Result<CheckpointExportNext> {
    let object = job
        .current()?
        .ok_or_else(|| invalid("Checkpoint export delivery is absent"))?;
    let bytes = if matches!(object, ObjectName::CheckpointData { .. }) {
        prepared_data(inner, tx, path, p, object)?
    } else {
        let v = manifest::read_ready(inner, path, p)?;
        if v.name() != object {
            return Err(invalid("Export manifest bytes differ"));
        }
        v.bytes().to_vec()
    };
    Ok(CheckpointExportNext::Delivery(CheckpointExportDelivery {
        sequence: job.0.next_delivery_sequence,
        name: object,
        bytes,
    }))
}
fn start(
    inner: &VaultInner,
    path: &std::path::Path,
    p: CheckpointPublicationReservation,
    store: StoreId,
) -> Result<CheckpointExportProgress> {
    require_publisher(inner)?;
    check_reservation(inner, p)?;
    let read = inner.db.read()?;
    if read
        .get_sealed::<Job>(Table::Settings, &key(JOB_PREFIX, p, store))?
        .is_some()
    {
        return load(inner, &read, p, store)?.progress();
    }
    drop(read);
    let tx = inner.db.write()?;
    let claim = opened(inner, path, p)?;
    let cursor = CatalogueWalker::new(
        inner.vault_id,
        claim.manifest.catalog_root.clone(),
        build::limits_in(inner, p)?,
    )?
    .save_cursor()?;
    let job = Job(pb::LocalCheckpointExport {
        manifest_object_name: claim.name.to_string(),
        catalogue_cursor: cursor,
        next_delivery_sequence: 1,
        ..Default::default()
    });
    let result = job.progress()?;
    tx.put_sealed(Table::Settings, &key(JOB_PREFIX, p, store), &job)?;
    tx.commit()?;
    Ok(result)
}
fn next(
    inner: &VaultInner,
    path: &std::path::Path,
    p: CheckpointPublicationReservation,
    store: StoreId,
) -> Result<CheckpointExportNext> {
    require_publisher(inner)?;
    let read = inner.db.read()?;
    let mut job = load(inner, &read, p, store)?;
    if job.0.complete {
        return Ok(CheckpointExportNext::Complete(job.progress()?));
    }
    if job.current()?.is_some() {
        return delivery(inner, &read, path, p, &job);
    }
    let before = job.encode_wire()?;
    let claim = opened(inner, path, p)?;
    let saved = job.cursor()?;
    if claim.name != name(&job.0.manifest_object_name)?
        || saved.root != claim.manifest.catalog_root.canonical_bytes()?
    {
        return Err(invalid(
            "Checkpoint export root differs from its ready manifest",
        ));
    }
    if !saved.complete {
        let mut pages = Vec::<String>::new();
        let (shard, cursor) = {
            let mut fetch = |object: &ObjectName| -> Result<Option<Vec<u8>>> {
                let bytes = prepared_data(inner, &read, path, p, *object)?;
                if !confirmed(&read, p, store, *object, job.0.next_delivery_sequence)?
                    && !pages.iter().any(|v| *v == object.to_string())
                {
                    pages.push(object.to_string());
                }
                if pages.len() > PENDING_MAX_COUNT {
                    return Err(invalid("Export pending path exceeds its bound"));
                }
                Ok(Some(bytes))
            };
            let mut walker = CatalogueWalker::resume(
                inner.vault_id,
                claim.manifest.catalog_root.clone(),
                limits(&saved)?,
                &job.0.catalogue_cursor,
                &mut fetch,
                &inner.index_keys,
            )?;
            let shard = walker.next(&mut fetch, &inner.index_keys)?;
            (shard, walker.save_cursor()?)
        };
        if let Some(shard) = shard {
            if !confirmed(&read, p, store, shard.name(), job.0.next_delivery_sequence)? {
                pages.push(shard.name().to_string());
            }
        }
        job.0.catalogue_cursor = cursor;
        job.0.pending_object_names = pages;
    }
    if job.0.pending_object_names.is_empty() && job.cursor()?.complete {
        for object in manifest::local_archives(inner, path, &claim.manifest, false)? {
            if !confirmed(&read, p, store, object, job.0.next_delivery_sequence)? {
                job.0.pending_object_names.push(object.to_string());
                break;
            }
        }
    }
    if job.0.pending_object_names.is_empty() && job.cursor()?.complete {
        job.0
            .pending_object_names
            .push(job.0.manifest_object_name.clone());
    }
    if job.encode_wire()? != before {
        drop(read);
        let tx = inner.db.write()?;
        tx.put_sealed(Table::Settings, &key(JOB_PREFIX, p, store), &job)?;
        tx.commit()?;
    }
    exit_at("after-export-stage");
    if job.current()?.is_some() {
        delivery(inner, &inner.db.read()?, path, p, &job)
    } else {
        Ok(CheckpointExportNext::Advanced(job.progress()?))
    }
}
fn acknowledge(
    inner: &VaultInner,
    p: CheckpointPublicationReservation,
    store: StoreId,
    sequence: u64,
    object: ObjectName,
) -> Result<CheckpointExportProgress> {
    require_publisher(inner)?;
    let tx = inner.db.write()?;
    let mut job = load(inner, &tx, p, store)?;
    if sequence != 0 && sequence < job.0.next_delivery_sequence {
        let receipt = tx
            .get_sealed::<Receipt>(Table::Settings, &receipt_key(p, store, sequence))?
            .ok_or_else(|| invalid("Old export acknowledgement lost its ordered receipt"))?;
        let confirmation = tx
            .get_sealed::<Confirmation>(Table::Settings, &confirmation_key(p, store, object)?)?
            .ok_or_else(|| invalid("Old export acknowledgement lost its exact point index"))?;
        if receipt.0 != object || confirmation.0 != sequence {
            return Err(Error::InvalidConfig(
                "Old export acknowledgement identity differs".into(),
            ));
        }
        return job.progress();
    }

    if job.0.complete
        || sequence == 0
        || sequence != job.0.next_delivery_sequence
        || job.current()? != Some(object)
    {
        return Err(Error::InvalidConfig(
            "Checkpoint export acknowledgement differs from its pending delivery".into(),
        ));
    }
    if tx
        .get_sealed::<Confirmation>(Table::Settings, &confirmation_key(p, store, object)?)?
        .is_some()
    {
        return Err(invalid("Checkpoint export object was already acknowledged"));
    }
    if matches!(object, ObjectName::Checkpoint { .. }) {
        job.0.complete = true;
        super::inputs::schedule_retirement(&tx, p)?;
    }
    job.0.next_delivery_sequence = sequence
        .checked_add(1)
        .ok_or_else(|| invalid("Export delivery sequence overflow"))?;
    job.0.confirmed_bytes = job
        .0
        .confirmed_bytes
        .checked_add(object_len(object)?)
        .ok_or_else(|| invalid("Export confirmed byte count overflow"))?;
    job.0.last_acknowledged_object_name = Some(object.to_string());
    job.0.pending_index += 1;
    if job.0.pending_index as usize == job.0.pending_object_names.len() {
        job.0.pending_object_names.clear();
        job.0.pending_index = 0;
    }
    tx.put_sealed(
        Table::Settings,
        &receipt_key(p, store, sequence),
        &Receipt(object),
    )?;
    tx.put_sealed(
        Table::Settings,
        &confirmation_key(p, store, object)?,
        &Confirmation(sequence),
    )?;
    tx.put_sealed(Table::Settings, &key(JOB_PREFIX, p, store), &job)?;
    let result = job.progress()?;
    tx.commit()?;
    exit_at("after-export-ack");
    Ok(result)
}
fn object_len(object: ObjectName) -> Result<u64> {
    match object {
        ObjectName::CheckpointData { len, .. } | ObjectName::Checkpoint { len, .. } => Ok(len),
        _ => Err(invalid("Export object kind differs")),
    }
}
impl Vault {
    /// Start or restore one exact per-store physical publication journal.
    pub fn start_checkpoint_export(
        &self,
        p: CheckpointPublicationReservation,
        store: StoreId,
    ) -> Result<CheckpointExportProgress> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            start(&inner, &self.path, p, store)
        })
    }
    /// Point-read positive local transport receipts, without remote I/O.
    pub fn checkpoint_export_progress(
        &self,
        p: CheckpointPublicationReservation,
        store: StoreId,
    ) -> Result<CheckpointExportProgress> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            load(&inner, &inner.db.read()?, p, store)?.progress()
        })
    }
    /// Stage at most one bounded catalogue path and shard, or replay one delivery.
    pub fn checkpoint_export_next(
        &self,
        p: CheckpointPublicationReservation,
        store: StoreId,
    ) -> Result<CheckpointExportNext> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            next(&inner, &self.path, p, store)
        })
    }
    /// Record one exact positive transport acknowledgement atomically with its
    /// ordered receipt, point index and durable next delivery position.
    pub fn acknowledge_checkpoint_export(
        &self,
        p: CheckpointPublicationReservation,
        store: StoreId,
        sequence: u64,
        object: ObjectName,
    ) -> Result<CheckpointExportProgress> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let mut inner = self.lock_inner()?;
            let progress = acknowledge(&inner, p, store, sequence, object)?;
            if progress.complete {
                super::inputs::reclaim_retired(&mut inner, &self.path)?;
            }
            Ok(progress)
        })
    }
}
fn exit_at(phase: &str) {
    #[cfg(test)]
    if std::env::var("CIPHERFS_EXPORT_CORE_EXIT_PHASE").as_deref() == Ok(phase) {
        std::process::exit(71);
    }
    #[cfg(not(test))]
    let _ = phase;
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checkpoint_export_core_exit_child() -> Result<()> {
        let Some(path) = std::env::var_os("CIPHERFS_EXPORT_CORE_EXIT_ROOT") else {
            return Ok(());
        };
        let vault = Vault::open(path, "pw")?;
        let p = vault.checkpoint_publication_reservation(1)?;
        let store = StoreId([91; 16]);
        if let CheckpointExportNext::Delivery(value) = vault.checkpoint_export_next(p, store)? {
            vault.acknowledge_checkpoint_export(p, store, value.sequence, value.name)?;
        }
        Err(invalid("Export child missed its process-exit boundary"))
    }
    #[test]
    fn checkpoint_export_core_process_exits_preserve_staging_and_atomic_receipt_indexes()
    -> Result<()> {
        for phase in ["after-export-stage", "after-export-ack"] {
            let root = tempfile::tempdir()?;
            let vault = Vault::create(root.path(), "pw")?;
            vault.write_file("original", b"source")?;
            let p = vault.reserve_checkpoint_publication()?;
            let mut build =
                vault.start_checkpoint_input_build(p, CheckpointInputBuildOptions::default())?;
            for round in 0..64 {
                if build.step()?.complete {
                    break;
                }
                assert!(round < 63);
            }
            for round in 0..64 {
                if build
                    .build_shards_step(ShardLimits::default(), CatalogueLimits::default())?
                    .root
                    .is_some()
                {
                    break;
                }
                assert!(round < 63);
            }
            build.prepare_manifest(ManifestLimits::default())?;
            let first = {
                let inner = vault.lock_inner()?;
                opened(&inner, root.path(), p)?.manifest.catalog_root.name()
            };
            let expected_bytes = vault.prepared_checkpoint_data(p, first)?;
            let store = StoreId([91; 16]);
            vault.start_checkpoint_export(p, store)?;
            drop(build);
            vault.close()?;
            let child = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", "core::vault::checkpoint_publication::export::tests::checkpoint_export_core_exit_child", "--nocapture"])
                .env("CIPHERFS_EXPORT_CORE_EXIT_ROOT", root.path()).env("CIPHERFS_EXPORT_CORE_EXIT_PHASE", phase).output()?;
            assert_eq!(
                child.status.code(),
                Some(71),
                "{phase}: {}",
                String::from_utf8_lossy(&child.stderr)
            );
            let vault = Vault::open(root.path(), "pw")?;
            vault.fsck(true)?;
            if phase == "after-export-stage" {
                let CheckpointExportNext::Delivery(value) =
                    vault.checkpoint_export_next(p, store)?
                else {
                    panic!("Expected exact pending root");
                };
                assert_eq!(value.name, first);
                assert_eq!(value.bytes, expected_bytes);
                assert_eq!(value.sequence, 1);
                assert_eq!(
                    vault
                        .checkpoint_export_progress(p, store)?
                        .confirmed_object_count,
                    0
                );
                vault.acknowledge_checkpoint_export(p, store, 1, first)?;
            }
            assert_eq!(
                vault
                    .acknowledge_checkpoint_export(p, store, 1, first)?
                    .confirmed_object_count,
                1
            );
            for round in 0..128 {
                match vault.checkpoint_export_next(p, store)? {
                    CheckpointExportNext::Delivery(value) => {
                        vault.acknowledge_checkpoint_export(
                            p,
                            store,
                            value.sequence,
                            value.name,
                        )?;
                    }
                    CheckpointExportNext::Complete(_) => break,
                    _ => panic!("Unexpected export barrier"),
                }
                vault.fsck(true)?;
                assert!(round < 127);
            }
            let complete = vault.checkpoint_export_progress(p, store)?;
            assert!(complete.complete);
            assert_eq!(
                vault.acknowledge_checkpoint_export(p, store, 1, first)?,
                complete
            );
            let build_directory = spool(root.path(), p, false)?.path().join("input-build");
            assert!(!build_directory.exists());
            vault.close()?;

            // A second store can be served offline from the publication spool
            // after the input sorter has been retired and the vault reopened.
            let vault = Vault::open(root.path(), "pw")?;
            let second_store = StoreId([92; 16]);
            vault.start_checkpoint_export(p, second_store)?;
            for round in 0..128 {
                match vault.checkpoint_export_next(p, second_store)? {
                    CheckpointExportNext::Delivery(value) => {
                        if value.name == first {
                            assert_eq!(value.bytes, expected_bytes);
                        }
                        vault.acknowledge_checkpoint_export(
                            p,
                            second_store,
                            value.sequence,
                            value.name,
                        )?;
                    }
                    CheckpointExportNext::Complete(progress) => {
                        assert_eq!(progress, complete);
                        break;
                    }
                    _ => panic!("Unexpected offline export barrier"),
                }
                assert!(round < 127);
            }
            vault.fsck(true)?;
        }
        Ok(())
    }
}
