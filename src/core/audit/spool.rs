//! Crash-stable publication of final ciphertext. A prepared nonce is never regenerated.
use super::persistence::{self, AuditDatabase, CURSOR_KEY, PREPARED_KEY, SPOOL_PREFIX};
use super::{AuditConfig, AuditEvent, AuditSegment, AuditSegmentHeader};
use crate::core::crypto::{DeviceKey, memory::LockedKey};
use crate::core::index::{DeviceId, KeyEpoch, ObjectName, VaultId};
use crate::core::owner::private::{FileIdentity, PrivateDirectory};
use crate::core::storage::metadata_store::{Table, TxRead};
use crate::core::wire::{WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Mutex;

fn sync_audit_directory(directory: &PrivateDirectory) -> Result<()> {
    directory.sync().inspect(|_| {
        // The private-directory abstraction performs fsync only on Unix.
        if cfg!(unix) {
            crate::core::work_metrics::record(
                crate::core::work_metrics::Counter::AuditDirectoryFsync,
                1,
            );
        }
    })
}

/// Keys are borrowed for CPU work only, never held over disk or network I/O.
pub(in crate::core) struct AuditSigner {
    material: Mutex<Option<SigningMaterial>>,
    device: DeviceId,
}
struct SigningMaterial {
    vault: VaultId,
    device: DeviceId,
    epoch: KeyEpoch,
    epoch_key: LockedKey,
    device_seed: LockedKey,
}
impl AuditSigner {
    pub(in crate::core) fn new(
        vault: VaultId,
        device: &DeviceKey,
        epoch: KeyEpoch,
        epoch_key: &[u8; 32],
    ) -> Result<Self> {
        Ok(Self {
            device: device.device_id(),
            material: Mutex::new(Some(SigningMaterial {
                vault,
                device: device.device_id(),
                epoch,
                epoch_key: LockedKey::new(epoch_key)?,
                device_seed: LockedKey::new(device.seed_bytes())?,
            })),
        })
    }
    pub(in crate::core) fn device(&self) -> DeviceId {
        self.device
    }
    pub(in crate::core) fn update_epoch(&self, epoch: KeyEpoch, key: &[u8; 32]) -> Result<()> {
        let mut guard = self.material.lock().map_err(|_| Error::Sealed)?;
        let material = guard.as_mut().ok_or(Error::Sealed)?;
        material.epoch = epoch;
        material.epoch_key = LockedKey::new(key)?;
        Ok(())
    }
    pub(in crate::core) fn revoke(&self) {
        self.material
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
    }
    fn seal(
        &self,
        seq: u64,
        prev: Option<[u8; 32]>,
        now_ms: u64,
        events: Vec<AuditEvent>,
    ) -> Result<Vec<u8>> {
        let guard = self.material.lock().map_err(|_| Error::Sealed)?;
        let keys = guard.as_ref().ok_or(Error::Sealed)?;
        let device = DeviceKey::from_seed(&keys.device_seed)?;
        AuditSegment {
            vault_id: keys.vault,
            header: AuditSegmentHeader {
                device: keys.device,
                seq,
                epoch: keys.epoch,
            },
            prev,
            time_epoch_ms: now_ms,
            events,
        }
        .encode(&keys.epoch_key, &device)
    }
}

pub(in crate::core) struct AuditSpool {
    directory: PrivateDirectory,
    lease_directory: PrivateDirectory,
    writer_identity: FileIdentity,
    // Keep this stable inode locked until every spool operation has stopped.
    _writer_lease: std::fs::File,
}
impl AuditSpool {
    pub(in crate::core) fn open(vault_path: &Path) -> Result<Self> {
        let root = PrivateDirectory::vault(vault_path)?;
        let audit = root.child("audit", true)?;
        sync_audit_directory(&root)?;
        let writer_lease = audit.open_file("writer.lock", true)?;
        writer_lease
            .try_lock()
            .map_err(|_| persistence::unavailable(None, None))?;
        let writer_identity = FileIdentity::of(&writer_lease)?;
        audit.verify_file("writer.lock", writer_identity)?;
        let directory = audit.child("spool", true)?;
        sync_audit_directory(&audit)?;
        Ok(Self {
            directory,
            lease_directory: audit,
            writer_identity,
            _writer_lease: writer_lease,
        })
    }
    fn check_writer(&self) -> Result<()> {
        self.lease_directory
            .verify_file("writer.lock", self.writer_identity)
    }
    fn file_name(name: &str) -> Result<&str> {
        let object = ObjectName::parse_checked(name)?;
        if !matches!(object, ObjectName::AuditSegment { .. }) {
            return Err(Error::Corrupted("Non-audit object in audit spool".into()));
        }
        name.rsplit('/')
            .next()
            .ok_or_else(|| Error::Corrupted("Invalid audit spool name".into()))
    }
    fn read(&self, name: &str, length: u64) -> Result<Vec<u8>> {
        if length > super::segment::MAX_AUDIT_SEGMENT_BYTES as u64 {
            return Err(Error::Corrupted("Oversized audit spool object".into()));
        }
        let mut bytes = Vec::new();
        self.directory
            .open_file(Self::file_name(name)?, false)?
            .take(length + 1)
            .read_to_end(&mut bytes)?;
        let object = ObjectName::parse_checked(name)?;
        if bytes.len() as u64 != length
            || !object.matches_payload(&bytes)
            || AuditSegment::object_name(&bytes)? != object
        {
            return Err(Error::Corrupted("Audit spool ciphertext mismatch".into()));
        }
        Ok(bytes)
    }
    fn publish_file(&self, prepared: &pb::LocalAuditPrepared) -> Result<()> {
        self.check_writer()?;
        let name = Self::file_name(&prepared.object_name)?;
        match self.directory.open_file(name, false) {
            Ok(_) => {
                self.read(&prepared.object_name, prepared.payload.len() as u64)?;
                return Ok(());
            }
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        // The stable temporary name belongs exclusively to the persisted prepared row.
        let temp = format!("pending-{:016x}", prepared.first_event_sequence);
        match self.directory.remove(&temp) {
            Ok(()) => {}
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let mut file = self.directory.create_file(&temp)?;
        file.write_all(&prepared.payload)?;
        file.sync_all().inspect(|_| {
            crate::core::work_metrics::record(
                crate::core::work_metrics::Counter::AuditSpoolFsync,
                1,
            )
        })?;
        drop(file);
        self.directory.replace(&temp, name)?;
        sync_audit_directory(&self.directory)?;
        Ok(())
    }
    /// Recover an earlier prepared ciphertext or prepare exactly one bounded batch.
    pub(in crate::core) fn prepare(
        &self,
        db: &AuditDatabase,
        signer: &AuditSigner,
        config: &AuditConfig,
        now_ms: u64,
    ) -> Result<Option<pb::LocalAuditPrepared>> {
        self.check_writer()?;
        // The audit worker alone owns preparations. Empty polls and recovery
        // reads need no database writer or durability barrier. A non-empty
        // outbox is still rechecked and prepared by the atomic writer below.
        let (prepared, has_outbox) = db.read(|tx| {
            let prepared =
                tx.get_sealed::<pb::LocalAuditPrepared>(Table::AuditCursor, PREPARED_KEY)?;
            if prepared.is_some() {
                return Ok((prepared, false));
            }
            let has_outbox = !tx.range_raw(Table::AuditOutbox, &[], None, 1)?.is_empty();
            if !has_outbox && persistence::cursor(tx)?.outbox_length_bytes != 0 {
                return Err(Error::Corrupted(
                    "Audit event cannot fit its segment budget".into(),
                ));
            }
            Ok((None, has_outbox))
        })?;
        if prepared.is_some() || !has_outbox {
            return Ok(prepared);
        }
        db.transaction(|tx| {
            if let Some(prepared) = tx.get_sealed(Table::AuditCursor, PREPARED_KEY)? {
                return Ok(Some(prepared));
            }
            let c = persistence::cursor(tx)?;
            let mut events = Vec::new();
            let mut estimated = 512u64;
            let mut charged = 0;
            let mut next = Vec::new();
            'pages: loop {
                let rows = tx.range_raw(Table::AuditOutbox, &next, None, 256)?;
                let last_page = rows.len() < 256;
                for (key, sealed) in rows {
                    let event: AuditEvent = tx.open_sealed(Table::AuditOutbox, &key, &sealed)?;
                    if key.as_slice() != event.sequence.to_be_bytes() {
                        return Err(Error::Corrupted("Audit outbox sequence mismatch".into()));
                    }
                    let len = event.encode_wire()?.len() as u64;
                    if estimated + len + 16 > config.segment_max_bytes {
                        break 'pages;
                    }
                    estimated += len + 16;
                    charged += len + 512;
                    next = event
                        .sequence
                        .checked_add(1)
                        .ok_or(Error::Aborted)?
                        .to_be_bytes()
                        .to_vec();
                    events.push(event);
                }
                if last_page {
                    break;
                }
            }
            if events.is_empty() {
                if c.outbox_length_bytes != 0 {
                    return Err(Error::Corrupted(
                        "Audit event cannot fit its segment budget".into(),
                    ));
                }
                return Ok(None);
            }
            let seq = c
                .last_segment_sequence
                .checked_add(1)
                .ok_or_else(|| Error::Corrupted("Audit segment sequence overflow".into()))?;
            let prev = if c.previous_hash.is_empty() {
                None
            } else {
                Some(crate::core::helpers::try_bytes_into(&c.previous_hash)?)
            };
            let first_event_sequence = events[0].sequence;
            let last_event_sequence = events.last().ok_or(Error::Aborted)?.sequence;
            let bytes = signer.seal(seq, prev, now_ms, events)?;
            if bytes.len() as u64 > config.segment_max_bytes {
                return Err(Error::Corrupted(
                    "Audit segment exceeded its preparation budget".into(),
                ));
            }
            let name = AuditSegment::object_name(&bytes)?;
            let prepared = pb::LocalAuditPrepared {
                object_name: name.to_string(),
                payload: bytes,
                first_event_sequence,
                last_event_sequence,
                event_length_bytes: charged,
            };
            tx.put_sealed(Table::AuditCursor, PREPARED_KEY, &prepared)?;
            Ok(Some(prepared))
        })
    }
    /// Durably publish an already prepared ciphertext before deleting its outbox rows.
    pub(in crate::core) fn complete(
        &self,
        db: &AuditDatabase,
        prepared: &pb::LocalAuditPrepared,
    ) -> Result<()> {
        let ObjectName::AuditSegment { seq, .. } =
            ObjectName::parse_checked(&prepared.object_name)?
        else {
            return Err(Error::Corrupted("Invalid prepared audit object".into()));
        };
        if AuditSegment::object_name(&prepared.payload)?.to_string() != prepared.object_name {
            return Err(Error::Corrupted("Prepared audit bytes mismatch".into()));
        }
        self.publish_file(prepared)?;
        #[cfg(test)]
        super::fault::stop("after_spool_fsync");
        db.transaction(|tx| {
            let actual: pb::LocalAuditPrepared =
                tx.get_sealed(Table::AuditCursor, PREPARED_KEY)?
                    .ok_or_else(|| Error::Corrupted("Prepared audit row disappeared".into()))?;
            if actual != *prepared {
                return Err(Error::Corrupted("Prepared audit row changed".into()));
            }
            let mut c = persistence::cursor(tx)?;
            if seq
                != c.last_segment_sequence
                    .checked_add(1)
                    .ok_or(Error::Aborted)?
            {
                return Err(Error::Corrupted("Prepared audit cursor mismatch".into()));
            }
            let end = prepared
                .last_event_sequence
                .checked_add(1)
                .ok_or(Error::Aborted)?
                .to_be_bytes();
            let mut charged = 0;
            let mut payload_bytes = 0;
            let mut expected = prepared.first_event_sequence;
            while expected <= prepared.last_event_sequence {
                let rows =
                    tx.range_raw(Table::AuditOutbox, &expected.to_be_bytes(), Some(&end), 256)?;
                if rows.is_empty() {
                    break;
                }
                for (key, sealed) in rows {
                    let event: AuditEvent = tx.open_sealed(Table::AuditOutbox, &key, &sealed)?;
                    if event.sequence != expected {
                        return Err(Error::Corrupted("Prepared audit coverage has a gap".into()));
                    }
                    expected += 1;
                    let length_bytes = event.encode_wire()?.len() as u64;
                    charged += length_bytes + 512;
                    payload_bytes += length_bytes + 16;
                    tx.remove_raw(Table::AuditOutbox, &key)?;
                }
            }
            if expected != prepared.last_event_sequence + 1
                || charged != prepared.event_length_bytes
            {
                return Err(Error::Corrupted("Prepared audit coverage mismatch".into()));
            }
            c.outbox_length_bytes = c
                .outbox_length_bytes
                .checked_sub(charged)
                .ok_or(Error::Aborted)?;
            c.outbox_payload_bytes = c
                .outbox_payload_bytes
                .checked_sub(payload_bytes)
                .ok_or(Error::Aborted)?;
            c.oldest_outbox_event_epoch_ms = tx
                .range_raw(Table::AuditOutbox, &[], None, 1)?
                .into_iter()
                .next()
                .map(|(key, value)| {
                    tx.open_sealed::<AuditEvent>(Table::AuditOutbox, &key, &value)
                        .map(|event| event.recorded_at_epoch_ms)
                })
                .transpose()?;
            c.spool_length_bytes = c
                .spool_length_bytes
                .checked_add(prepared.payload.len() as u64 + 512)
                .ok_or(Error::Aborted)?;
            c.last_segment_sequence = seq;
            c.previous_hash = blake3::hash(&prepared.payload).as_bytes().to_vec();
            tx.put_sealed(
                Table::AuditCursor,
                &persistence::spool_key(seq),
                &pb::LocalAuditSpool {
                    object_name: prepared.object_name.clone(),
                    length_bytes: prepared.payload.len() as u64,
                    acknowledged_stores: Vec::new(),
                    required_stores: Vec::new(),
                    publication_complete: false,
                },
            )?;
            tx.put_sealed(Table::AuditCursor, CURSOR_KEY, &c)?;
            tx.remove_raw(Table::AuditCursor, PREPARED_KEY)?;
            Ok(())
        })
    }
    pub(in crate::core) fn flush(
        &self,
        db: &AuditDatabase,
        signer: &AuditSigner,
        config: &AuditConfig,
        now_ms: u64,
    ) -> Result<()> {
        while let Some(prepared) = self.prepare(db, signer, config, now_ms)? {
            #[cfg(test)]
            super::fault::stop("after_prepare");
            self.complete(db, &prepared)?;
            #[cfg(test)]
            super::fault::stop("after_spool_commit");
        }
        Ok(())
    }
    /// Export full byte-budget segments, retaining an undersized open tail.
    pub(in crate::core) fn flush_sized(
        &self,
        db: &AuditDatabase,
        signer: &AuditSigner,
        config: &AuditConfig,
        now_ms: u64,
    ) -> Result<()> {
        while db.read(|tx| {
            Ok(persistence::cursor(tx)?
                .outbox_payload_bytes
                .saturating_add(512)
                >= config.segment_max_bytes)
        })? {
            let Some(prepared) = self.prepare(db, signer, config, now_ms)? else {
                break;
            };
            #[cfg(test)]
            super::fault::stop("after_prepare");
            self.complete(db, &prepared)?;
            #[cfg(test)]
            super::fault::stop("after_spool_commit");
        }
        Ok(())
    }

    /// All-store proof is durable before unlinking ciphertext; crash recovery finishes cleanup.
    pub(in crate::core) fn acknowledge(
        &self,
        db: &AuditDatabase,
        name: ObjectName,
        store: crate::core::StoreId,
        mut required: Vec<crate::core::StoreId>,
    ) -> Result<()> {
        let ObjectName::AuditSegment { seq, .. } = name else {
            return Err(Error::InvalidConfig(
                "Only audit segments can be acknowledged".into(),
            ));
        };
        required.sort();
        required.dedup();
        if required.is_empty() || required.len() > 4096 || !required.contains(&store) {
            return Err(Error::InvalidConfig(
                "Invalid audit publication store set".into(),
            ));
        }
        db.transaction(|tx| {
            let key = persistence::spool_key(seq);
            let Some(mut row) = tx.get_sealed::<pb::LocalAuditSpool>(Table::AuditCursor, &key)?
            else {
                return if seq <= persistence::cursor(tx)?.last_published_sequence {
                    Ok(())
                } else {
                    Err(Error::NotFound("Audit spool entry unavailable".into()))
                };
            };
            if row.object_name != name.to_string() {
                return Err(Error::Corrupted(
                    "Audit publication acknowledgment object mismatch".into(),
                ));
            }
            if !row.publication_complete {
                if !row.acknowledged_stores.contains(&store.0.to_vec()) {
                    row.acknowledged_stores.push(store.0.to_vec());
                    row.acknowledged_stores.sort();
                }
                row.required_stores = required.iter().map(|s| s.0.to_vec()).collect();
                row.publication_complete = row
                    .required_stores
                    .iter()
                    .all(|s| row.acknowledged_stores.contains(s));
                tx.put_sealed(Table::AuditCursor, &key, &row)?;
            }
            Ok(())
        })?;
        self.cleanup_published(db)
    }
    pub(in crate::core) fn cleanup_published(&self, db: &AuditDatabase) -> Result<()> {
        self.check_writer()?;
        loop {
            let next = db.read(|tx| {
                let c = persistence::cursor(tx)?;
                let seq = c
                    .last_published_sequence
                    .checked_add(1)
                    .ok_or(Error::Aborted)?;
                let row = tx.get_sealed::<pb::LocalAuditSpool>(
                    Table::AuditCursor,
                    &persistence::spool_key(seq),
                )?;
                Ok(row.filter(|r| r.publication_complete).map(|r| (seq, r)))
            })?;
            let Some((seq, row)) = next else {
                return Ok(());
            };
            if row.required_stores.is_empty()
                || !row
                    .required_stores
                    .iter()
                    .all(|s| s.len() == 16 && row.acknowledged_stores.contains(s))
            {
                return Err(Error::Corrupted(
                    "Audit spool completion lacks all-store proof".into(),
                ));
            }
            match self.directory.remove(Self::file_name(&row.object_name)?) {
                Ok(()) => {}
                Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            sync_audit_directory(&self.directory)?;
            db.transaction(|tx| {
                let mut c = persistence::cursor(tx)?;
                if seq
                    != c.last_published_sequence
                        .checked_add(1)
                        .ok_or(Error::Aborted)?
                {
                    return Err(Error::Corrupted("Audit publication cursor changed".into()));
                }
                let actual: pb::LocalAuditSpool = tx
                    .get_sealed(Table::AuditCursor, &persistence::spool_key(seq))?
                    .ok_or(Error::Aborted)?;
                if actual != row {
                    return Err(Error::Corrupted(
                        "Audit publication completion changed".into(),
                    ));
                }
                c.last_published_sequence = seq;
                c.spool_length_bytes = c
                    .spool_length_bytes
                    .checked_sub(row.length_bytes + 512)
                    .ok_or(Error::Aborted)?;
                tx.put_sealed(Table::AuditCursor, CURSOR_KEY, &c)?;
                tx.remove_raw(Table::AuditCursor, &persistence::spool_key(seq))?;
                Ok(())
            })?;
        }
    }
    pub(in crate::core) fn pending(
        &self,
        db: &AuditDatabase,
        limit: usize,
    ) -> Result<Vec<(ObjectName, Vec<u8>)>> {
        self.pending_bounded(db, limit, false)
    }
    pub(in crate::core) fn query_objects(
        &self,
        db: &AuditDatabase,
    ) -> Result<Vec<(ObjectName, Vec<u8>)>> {
        self.pending_bounded(db, super::AUDIT_QUERY_MAX_SEGMENTS + 1, true)
    }
    fn pending_bounded(
        &self,
        db: &AuditDatabase,
        limit: usize,
        strict: bool,
    ) -> Result<Vec<(ObjectName, Vec<u8>)>> {
        self.cleanup_published(db)?;
        let manifests = db.read(|tx| {
            tx.range_raw(
                Table::AuditCursor,
                &[SPOOL_PREFIX],
                Some(&[SPOOL_PREFIX + 1]),
                limit,
            )?
            .into_iter()
            .map(|(key, bytes)| {
                tx.open_sealed::<pb::LocalAuditSpool>(Table::AuditCursor, &key, &bytes)
            })
            .collect::<Result<Vec<_>>>()
        })?;
        if strict && manifests.len() > super::AUDIT_QUERY_MAX_SEGMENTS {
            return Err(Error::InvalidConfig(
                "Audit query segment budget exceeded".into(),
            ));
        }
        let mut output = Vec::new();
        let mut length_bytes = 0u64;
        for m in manifests {
            if m.publication_complete {
                continue;
            }
            if length_bytes.saturating_add(m.length_bytes)
                > super::segment::MAX_AUDIT_SEGMENT_BYTES as u64
            {
                if strict {
                    return Err(Error::InvalidConfig(
                        "Audit query ciphertext budget exceeded".into(),
                    ));
                }
                break;
            }
            output.push((
                ObjectName::parse_checked(&m.object_name)?,
                self.read(&m.object_name, m.length_bytes)?,
            ));
            length_bytes += m.length_bytes;
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::audit::{AuditActor, AuditChain, AuditId, AuditOperation, AuditResult};
    use crate::core::storage::MetadataStore;
    use std::sync::Arc;

    #[test]
    fn frozen_audit_outbox_reopens_with_exact_events()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/core/vector-vault-audit-outbox");
        let manifest = std::fs::read(source.join("hashes.json"))?;
        assert_eq!(
            blake3::hash(&manifest).to_hex().as_str(),
            "539e98dc1093f8408219f91abeadcab85ad417d338e2a5ecbc5dd69f91cbc95a"
        );
        let hashes: std::collections::BTreeMap<String, String> = serde_json::from_slice(&manifest)?;
        assert_eq!(hashes.len(), 1);
        let original = std::fs::read(source.join("metadata.redb"))?;
        assert_eq!(
            blake3::hash(&original).to_hex().as_str(),
            hashes["metadata.redb"]
        );
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("metadata.redb");
        std::fs::write(&path, original)?;
        let database = Arc::new(crate::core::storage::kv::KvDatabase::open_redb(path)?);
        let backend = AuditDatabase::new(database, &[2; 32])?;
        let events = backend.read(|tx| tx.all_sealed::<AuditEvent>(Table::AuditOutbox))?;
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].1.sequence, 1);
        assert_eq!(events[1].1.sequence, 2);
        assert_eq!(events[1].1.output_bytes, Some(99));
        assert!(
            backend
                .read(|tx| persistence::cursor(tx))?
                .outbox_length_bytes
                > 0
        );
        Ok(())
    }

    #[test]
    fn empty_spool_polling_does_not_wait_for_the_database_writer() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        let device = DeviceKey::from_seed(&[1; 32])?;
        let backend = Arc::new(AuditDatabase::new(db.db.clone(), &[2; 32])?);
        let signer = AuditSigner::new(VaultId([3; 16]), &device, KeyEpoch([4; 32]), &[5; 32])?;
        let spool = AuditSpool::open(tmp.path())?;
        let held = db.db.begin_write().map_err(|_| Error::Aborted)?;
        let (tx, rx) = std::sync::mpsc::channel();
        let worker_backend = backend.clone();
        let worker = std::thread::spawn(move || {
            let result = (|| {
                assert!(
                    spool
                        .prepare(&worker_backend, &signer, &AuditConfig::default(), 1)?
                        .is_none()
                );
                assert!(spool.pending(&worker_backend, 1)?.is_empty());
                Ok(())
            })();
            let _ = tx.send(result);
        });
        let observed = rx.recv_timeout(std::time::Duration::from_secs(1));
        drop(held);
        worker.join().map_err(|_| Error::Aborted)?;
        assert!(
            observed.is_ok(),
            "empty audit polling tried to acquire the database writer"
        );
        observed.map_err(|_| Error::Aborted)?
    }

    #[test]
    fn crash_prepared_segment_reuses_exact_bytes_before_outbox_removal() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        let device = DeviceKey::from_seed(&[1; 32])?;
        let backend = AuditDatabase::new(db.db.clone(), &[2; 32])?;
        let signer = AuditSigner::new(VaultId([3; 16]), &device, KeyEpoch([4; 32]), &[5; 32])?;
        let config = AuditConfig::default();
        let spool = AuditSpool::open(tmp.path())?;
        let mut actor = AuditActor::local(device.device_id());
        actor.application_id = Some("PRIVATE_APP_CANARY".into());
        let start = backend.transaction(|tx| {
            persistence::start(
                tx,
                &config,
                AuditEvent::started(actor, AuditOperation::Read, 42)?,
            )
        })?;
        let mut end = start;
        end.event_id = AuditId::random()?;
        end.result = AuditResult::Succeeded;
        end.output_bytes = Some(99);
        backend.transaction(|tx| persistence::finish(tx, &config, end))?;
        if let Some(destination) = std::env::var_os("CIPHERFS_AUDIT_OUTBOX_FIXTURE_PATH") {
            let destination = std::path::PathBuf::from(destination);
            std::fs::create_dir(&destination)?;
            std::fs::copy(
                tmp.path().join("metadata.redb"),
                destination.join("metadata.redb"),
            )?;
        }
        let prepared = spool
            .prepare(&backend, &signer, &config, 43)?
            .ok_or(Error::Aborted)?;
        // Simulate a crash after final fsync but before the database transition.
        spool.publish_file(&prepared)?;
        drop(backend);
        drop(signer);
        drop(spool);
        let reopened = AuditDatabase::new(db.db.clone(), &[2; 32])?;
        let signer = AuditSigner::new(VaultId([3; 16]), &device, KeyEpoch([4; 32]), &[5; 32])?;
        let spool = AuditSpool::open(tmp.path())?;
        let replay = spool
            .prepare(&reopened, &signer, &config, 1000)?
            .ok_or(Error::Aborted)?;
        assert_eq!(prepared, replay);
        spool.complete(&reopened, &replay)?;
        assert!(spool.prepare(&reopened, &signer, &config, 1001)?.is_none());
        let objects = spool.pending(&reopened, 1)?;
        assert_eq!(objects.len(), 1);
        assert_eq!(objects[0].1, prepared.payload);
        let mut chain = AuditChain::new(VaultId([3; 16]), device.device_id(), 16)?;
        assert_eq!(chain.accept(&objects[0].1, &[5; 32])?.events.len(), 2);
        let c = reopened.transaction(|tx| persistence::cursor(tx))?;
        assert_eq!(c.outbox_length_bytes, 0);
        assert_eq!(c.last_segment_sequence, 1);
        assert_eq!(c.pending_operations_count, 0);
        let name = objects[0].0;
        let stores = vec![crate::core::StoreId([8; 16]), crate::core::StoreId([9; 16])];
        spool.acknowledge(&reopened, name, stores[0], stores.clone())?;
        assert_eq!(spool.pending(&reopened, 1)?.len(), 1);
        spool.acknowledge(&reopened, name, stores[1], stores.clone())?;
        assert!(spool.pending(&reopened, 1)?.is_empty());
        assert_eq!(
            reopened
                .transaction(|tx| persistence::cursor(tx))?
                .last_published_sequence,
            1
        );
        spool.acknowledge(&reopened, name, stores[0], stores)?;
        // Windows locks an open database file against reads by other handles.
        drop(reopened);
        drop(db);
        for bytes in [
            &std::fs::read(tmp.path().join("metadata.redb"))?,
            &objects[0].1,
        ] {
            for needle in [
                b"PRIVATE_APP_CANARY".as_slice(),
                b"operation_id",
                b"audit_schema_version",
            ] {
                assert!(!bytes.windows(needle.len()).any(|w| w == needle));
            }
        }
        Ok(())
    }
}
