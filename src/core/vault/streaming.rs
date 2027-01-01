//! Encrypted full-file staging outside the vault mutex, then atomic publication.

use super::*;
use std::{
    io::{self, Read},
    sync::Weak,
};

/// Admission for complete Core writes, shared by every Vault clone.
/// Standalone staging remains explicitly revocable by ordinary Core close.
#[derive(Default)]
pub(super) struct WriteAdmission {
    state: std::sync::Mutex<WriteAdmissionState>,
    drained: std::sync::Condvar,
}

#[derive(Default)]
struct WriteAdmissionState {
    closing: bool,
    sealed: bool,
    active: usize,
}

pub(super) struct WriteOperation<'a> {
    admission: &'a WriteAdmission,
}

impl Drop for WriteOperation<'_> {
    fn drop(&mut self) {
        let mut state = self
            .admission
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.active -= 1;
        if state.active == 0 {
            self.admission.drained.notify_all();
        }
    }
}

impl WriteAdmission {
    pub(super) fn admit(&self) -> Result<WriteOperation<'_>> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| Error::Locked("Write admission is unavailable".into()))?;
        if state.closing {
            if state.sealed {
                return Err(Error::Sealed);
            }
            return Err(Error::Locked("Vault is closing".into()));
        }
        state.active = state
            .active
            .checked_add(1)
            .ok_or_else(|| Error::Other("Too many admitted writes".into()))?;
        Ok(WriteOperation { admission: self })
    }

    fn close(&self) -> Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| Error::Locked("Write admission is unavailable".into()))?;
        state.closing = true;
        while state.active != 0 {
            state = self
                .drained
                .wait(state)
                .map_err(|_| Error::Locked("Write admission is unavailable".into()))?;
        }
        Ok(())
    }

    pub(super) fn sealed() -> Self {
        Self {
            state: std::sync::Mutex::new(WriteAdmissionState {
                closing: true,
                sealed: true,
                active: 0,
            }),
            drained: std::sync::Condvar::new(),
        }
    }
    pub(super) fn seal(&self) -> Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| Error::Locked("Write admission is unavailable".into()))?;
        state.closing = true;
        state.sealed = true;
        while state.active != 0 {
            state = self
                .drained
                .wait(state)
                .map_err(|_| Error::Locked("Write admission is unavailable".into()))?;
        }
        Ok(())
    }
    pub(super) fn resume(&self) -> Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| Error::Locked("Write admission is unavailable".into()))?;
        if state.active != 0 {
            return Err(Error::Locked("Write admission has not drained".into()));
        }
        state.sealed = false;
        state.closing = false;
        Ok(())
    }
}

/// Exact identities returned from one completed write under its commit lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WriteReceipt {
    /// Stable file identity selected or created by this transaction.
    pub file: FileId,
    /// Exact version produced by this transaction.
    pub version: VersionId,
    /// This version has no shared replication acknowledgements.
    pub local_only: bool,
}

/// One unpublished encrypted file body. Dropping it releases all staged references.
/// It owns no metadata database handle and can commit only to its original vault.
pub struct StagedWrite {
    object_identity: Option<crate::core::index::ObjectIdentity>,
    path: String,
    file: Option<FileId>,
    /// Where the finished body goes.
    local: bool,
    owner: Weak<Mutex<VaultInner>>,
    cas: Arc<ContentAddressedStorage>,
    packs: Option<super::remote_packs::WritePackBuilder>,
    live: Arc<AccessState>,
    epoch: KeyEpoch,
    chunker: ChunkingStrategy,
    size_hint_bytes: Option<u64>,
    content_max_units: usize,
    body: ContentBody,
    /// Where the stored content type comes from.
    content_type: ContentType,
    keys: UnitKeys,
    reusable: Option<ContentBody>,
    /// Units this write has already sealed; a repeated unit is sealed once.
    sealed: std::collections::HashSet<crate::core::index::UnitId>,
    /// Units this write references at an existing location instead of
    /// uploading, with what it falls back to and whether the location may
    /// belong to another file. The commit checks each location again.
    borrowed:
        std::collections::HashMap<crate::core::index::UnitId, (super::write_reuse::Fallback, bool)>,
    complete: bool,
    audit: Option<crate::core::audit::scope::AuditScope>,
    #[cfg(test)]
    on_publication: Option<Box<dyn FnOnce() + Send>>,
}

fn release_staged_units(cas: &ContentAddressedStorage, units: &[UnitRef]) {
    if let Err(_error) =
        cas.release_staged_chunks(&units.iter().map(|unit| unit.id).collect::<Vec<_>>())
    {
        tracing::warn!(
            error_code = "staged_content_release_failed",
            "Failed to release staged content references"
        );
    }
}

impl Drop for StagedWrite {
    fn drop(&mut self) {
        release_staged_units(&self.cas, &self.body.units);
        if let Some(old) = &self.reusable {
            release_staged_units(&self.cas, &old.units);
        }
        if let Some(mut audit) = self.audit.take() {
            audit.cancel_unpublished();
        }
    }
}

fn finish_staging(
    mut audit: crate::core::audit::scope::AuditScope,
    result: Result<StagedWrite>,
) -> Result<StagedWrite> {
    match result {
        Ok(mut staged) => {
            staged.audit = Some(audit);
            Ok(staged)
        }
        Err(error) => {
            let result: Result<StagedWrite> = Err(error);
            audit.finish(&result)?;
            result
        }
    }
}

impl StagedWrite {
    /// Supply an advisory source length before consuming input. Actual size comes from EOF.
    pub fn with_size_hint_bytes(mut self, size_hint_bytes: Option<u64>) -> Self {
        self.size_hint_bytes = size_hint_bytes;
        self
    }

    pub(super) fn with_in_memory_body(mut self, length: usize) -> Self {
        self = self.with_size_hint_bytes(Some(length as u64));
        if length < super::remote_packs::MIN_PACK_BYTES as usize {
            if let Some(packs) = &mut self.packs {
                packs.buffer_small_body();
            }
        }
        self
    }

    fn seal_new_unit(&mut self, plaintext: Vec<u8>) -> Result<()> {
        let id = self.keys.unit_id(&plaintext)?;
        self.seal_named_unit(id, plaintext)
    }

    fn seal_named_unit(
        &mut self,
        id: crate::core::index::UnitId,
        plaintext: Vec<u8>,
    ) -> Result<()> {
        if self.sealed.contains(&id) {
            // The same plaintext earlier in this write: reference that unit.
            let plain_len = u32::try_from(plaintext.len())
                .map_err(|_| Error::Other("Content unit exceeds the format limit".into()))?;
            self.cas.pin_staged_ciphertext(id)?;
            self.body.units.push(UnitRef { id, plain_len });
            return Ok(());
        }
        // The locator states the scheme this unit was actually sealed under.
        let (unit, encryption, ciphertext) = self.keys.seal_named(self.epoch, id, plaintext)?;
        self.cas.pin_staged_ciphertext(unit.id)?;
        self.sealed.insert(unit.id);
        self.body.units.push(unit);
        if let Some(packs) = &mut self.packs {
            packs.add(unit.id, encryption, ciphertext)?;
        }
        Ok(())
    }

    /// Give staging admission a deadline for this write.
    ///
    /// Capacity can recover while a holder drains staging. Expiry returns
    /// [`Error::StorageFull`] and discards the uncommitted staging.
    pub fn with_staging_deadline(mut self, deadline: std::time::Instant) -> Self {
        if let Some(packs) = &mut self.packs {
            packs.set_staging_deadline(deadline);
        }
        self
    }

    /// Consume a verified-size upload, sharing a pack for complete small bodies.
    pub fn read_from_sized_reader<R: Read>(self, reader: R, length_bytes: u64) -> Result<Self> {
        let mut staged = self.with_size_hint_bytes(Some(length_bytes));
        if length_bytes < super::remote_packs::MIN_PACK_BYTES {
            let audit = staged
                .audit
                .take()
                .unwrap_or_else(crate::core::audit::scope::AuditScope::disabled);
            let result = audit.run(|| {
                let length = length_bytes as usize;
                let mut bytes = Vec::with_capacity(length + 1);
                reader.take(length_bytes + 1).read_to_end(&mut bytes)?;
                if bytes.len() != length {
                    return Err(
                        io::Error::new(io::ErrorKind::InvalidData, "Upload size changed").into(),
                    );
                }
                staged
                    .with_in_memory_body(length)
                    .consume_reader(io::Cursor::new(bytes))
            });
            return finish_staging(audit, result);
        }
        staged.read_from_reader(reader)
    }

    /// Override this write's boundary selection without changing other writers.
    pub fn with_chunking(mut self, chunking: ChunkingStrategy) -> Result<Self> {
        chunking.validate()?;
        self.chunker = chunking;
        Ok(self)
    }
    /// Canonical destination captured during write preparation.
    pub fn path(&self) -> &str {
        &self.path
    }
    /// Whether publication follows the device-local-only entry rules.
    pub fn is_local_only(&self) -> bool {
        self.local
    }

    fn check_live(&self) -> Result<()> {
        self.live.check()
    }

    /// Consume the source with bounded plaintext buffers and encrypted CAS writes.
    /// No vault mutex is held while waiting for input; an error discards the staging.
    pub fn read_from_reader<R: Read>(mut self, reader: R) -> Result<Self> {
        let audit = self
            .audit
            .take()
            .unwrap_or_else(crate::core::audit::scope::AuditScope::disabled);
        let result = audit.run(|| self.consume_reader(reader));
        finish_staging(audit, result)
    }

    /// Whether `sealed`, a body this vault already encrypted in the same
    /// subtree, can complete this write without reading it again. Units are
    /// named by their plaintext, so any such body's units serve.
    pub(super) fn can_adopt(&self, sealed: &ContentBody) -> bool {
        !self.complete && self.object_identity.is_none() && sealed.subtree == self.body.subtree
    }

    /// Reference an existing copy of `id` instead of uploading this one, when
    /// that copy may be reused (see `reusable_location`). A copy this device
    /// holds is pinned as the fallback; otherwise this write's ciphertext
    /// waits in temporary staging within the staging budget, and once that
    /// budget is spent the unit is uploaded as usual. Returns whether the
    /// unit was taken care of; `false` leaves it to be sealed into a pack.
    fn reference_existing(
        &mut self,
        id: crate::core::index::UnitId,
        plaintext: &[u8],
        other_file: bool,
    ) -> Result<bool> {
        if self.local || self.packs.is_none() {
            return Ok(false);
        }
        if self.borrowed.contains_key(&id) {
            self.cas.retain_staged_chunks(&[id])?;
            return Ok(true);
        }
        let encryption = self.keys.encryption(self.epoch);
        let reusable = {
            let owner = self
                .owner
                .upgrade()
                .ok_or_else(|| Error::Locked("Vault is closed".into()))?;
            let inner = owner
                .lock()
                .map_err(|_| Error::Locked("Vault lock poisoned".into()))?;
            let tx = inner.db.read()?;
            inner.reusable_location(&tx, &id, encryption, other_file)?
        };
        if !reusable {
            return Ok(false);
        }
        let fallback = if self.cas.has_cached_chunk(&id)? {
            self.cas.retain_staged_chunks(&[id])?;
            super::write_reuse::Fallback::Held
        } else {
            let (_, sealed, ciphertext) =
                self.keys.seal_named(self.epoch, id, plaintext.to_vec())?;
            let packs = self.packs.as_mut().ok_or(Error::Aborted)?;
            match packs.space().reserve(ciphertext.len() as u64, false) {
                Ok(reservation) => {
                    self.cas.put_staged_chunk(&id, &ciphertext)?;
                    super::write_reuse::Fallback::Sealed {
                        encryption: sealed,
                        _reservation: reservation,
                    }
                }
                // The staging budget is spent: upload this copy as usual.
                Err(_) => {
                    self.cas.pin_staged_ciphertext(id)?;
                    self.sealed.insert(id);
                    packs.add(id, sealed, ciphertext)?;
                    return Ok(true);
                }
            }
        };
        self.borrowed.insert(id, (fallback, other_file));
        Ok(true)
    }

    /// Publish the leaf page the last N units fill. A page a live segment
    /// already carries is not sent again. The commit later adds every page
    /// that is no longer carried, such as one an admitted compaction may
    /// have removed while the upload ran; carrying a page twice changes
    /// nothing.
    fn publish_full_leaf(&mut self) -> Result<()> {
        let size = crate::core::index::manifest::MANIFEST_LEAF_MAX_UNITS;
        let units = &self.body.units[self.body.units.len() - size..];
        let page = crate::core::index::manifest::ManifestPage::Leaf(units.to_vec());
        let digest = page.digest()?;
        let owner = self
            .owner
            .upgrade()
            .ok_or_else(|| Error::Locked("Vault is closed".into()))?;
        let mut inner = owner
            .lock()
            .map_err(|_| Error::Locked("Vault lock poisoned".into()))?;
        inner.check()?;
        if crate::core::storage::manifest_pages::still_carried(&inner.db.read()?, &digest)? {
            return Ok(());
        }
        inner.commit(vec![IndexRecord::Manifest(page)]).map(drop)
    }

    /// Check every referenced location again under the vault lock. A copy
    /// fenced or otherwise no longer reusable since it was chosen is
    /// replaced by the fallback: the held copy, re-packed under its own
    /// encryption, or this write's own ciphertext. Units sealed by this
    /// write go into its own packs, which nothing publishes before the
    /// commit, so no fence can reach them in between.
    fn recheck_borrowed_units(&mut self, inner: &VaultInner) -> Result<()> {
        if self.borrowed.is_empty() {
            return Ok(());
        }
        let packs = self.packs.as_mut().ok_or(Error::Aborted)?;
        // The caller holds the vault lock, which a draining holder also needs.
        packs.end_timed_staging_wait();
        let tx = inner.db.read()?;
        let current = self.keys.encryption(self.epoch);
        for (id, (fallback, other_file)) in &self.borrowed {
            if inner.reusable_location(&tx, id, current, *other_file)? {
                continue;
            }
            let bytes = self
                .cas
                .get_staged_write_chunk(id)?
                .ok_or(Error::ContentUnavailable)?;
            let encryption = match fallback {
                super::write_reuse::Fallback::Held => self.keys.encryption_of(id, &bytes)?,
                super::write_reuse::Fallback::Sealed { encryption, .. } => *encryption,
            };
            packs.add(*id, encryption, bytes)?;
        }
        Ok(())
    }

    fn recover_unlocated_reused_units(&mut self, inner: &VaultInner) -> Result<()> {
        self.recheck_borrowed_units(inner)?;
        let Some(previous) = &self.reusable else {
            return Ok(());
        };
        let packs = self.packs.as_mut().ok_or(Error::Aborted)?;
        // The caller holds the vault lock, which a draining holder also needs.
        packs.end_timed_staging_wait();
        let previous_hashes: std::collections::HashSet<_> =
            previous.units.iter().map(|unit| unit.id).collect();
        let tx = inner.db.read()?;
        for unit in &self.body.units {
            if previous_hashes.contains(&unit.id)
                && !self.borrowed.contains_key(&unit.id)
                && (!self.cas.has_cached_chunk(&unit.id)?
                    || (!inner.open_remote_pack_contains(&unit.id)
                        && super::positions::fenced_only(&tx, &unit.id)?))
            {
                let bytes = self
                    .cas
                    .get_staged_write_chunk(&unit.id)?
                    .ok_or(Error::ContentUnavailable)?;
                let encryption = self.keys.encryption_of(&unit.id, &bytes)?;
                packs.add(unit.id, encryption, bytes)?;
            }
        }
        Ok(())
    }

    /// Complete this write with an adoptable sealed body (see
    /// [`Self::can_adopt`]), holding its units like freshly staged ones.
    pub(super) fn adopt_sealed_body(mut self, sealed: &ContentBody) -> Result<Self> {
        let audit = self
            .audit
            .take()
            .unwrap_or_else(crate::core::audit::scope::AuditScope::disabled);
        let result = audit.run(|| {
            self.check_live()?;
            if !self.can_adopt(sealed) {
                return Err(Error::InvalidConfig(
                    "Sealed body does not match this staged write".into(),
                ));
            }
            sealed.validate()?;
            self.cas.retain_staged_chunks(
                &sealed.units.iter().map(|unit| unit.id).collect::<Vec<_>>(),
            )?;
            self.body.units = sealed.units.clone();
            if self.packs.is_some() {
                // A previous-version unit is kept where it lies only when that
                // copy may be reused; otherwise its bytes go into this write's
                // packs under their own encryption.
                let mut retained = std::collections::HashSet::new();
                if let Some(previous) = &self.reusable {
                    let owner = self
                        .owner
                        .upgrade()
                        .ok_or_else(|| Error::Locked("Vault is closed".into()))?;
                    let inner = owner
                        .lock()
                        .map_err(|_| Error::Locked("Vault lock poisoned".into()))?;
                    let tx = inner.db.read()?;
                    let current = self.keys.encryption(self.epoch);
                    for unit in &previous.units {
                        if !retained.contains(&unit.id)
                            && inner.reusable_location(&tx, &unit.id, current, false)?
                        {
                            retained.insert(unit.id);
                        }
                    }
                }
                let packs = self.packs.as_mut().ok_or(Error::Aborted)?;
                for unit in &self.body.units {
                    if !retained.contains(&unit.id) {
                        let bytes = self
                            .cas
                            .get_staged_write_chunk(&unit.id)?
                            .ok_or(Error::ContentUnavailable)?;
                        let encryption = self.keys.encryption_of(&unit.id, &bytes)?;
                        packs.add(unit.id, encryption, bytes)?;
                    }
                }
            }
            self.body.size = sealed.size;
            self.body.content_type.clone_from(&sealed.content_type);
            self.body.attributes.clone_from(&sealed.attributes);
            if let ContentType::Given(content_type) = &self.content_type {
                self.body.content_type.clone_from(content_type);
            }
            crate::core::audit::scope::input(sealed.size);
            self.complete = true;
            Ok(self)
        });
        finish_staging(audit, result)
    }

    fn consume_reader<R: Read>(mut self, reader: R) -> Result<Self> {
        self.check_live()?;
        if self.complete {
            return Err(Error::InvalidConfig(
                "Staged write already reached EOF".into(),
            ));
        }
        let mut reader = crate::core::audit::scope::CountingReader::new(reader);
        let object = self.object_identity.is_some();
        let mut prefix = Vec::new();
        if object {
            let probe_size_bytes = super::objects::MAX_OBJECT_BODY_BYTES as usize + 1;
            let mut buffer = [0u8; 64 * 1024];
            while prefix.len() < probe_size_bytes {
                let wanted = buffer.len().min(probe_size_bytes - prefix.len());
                let count = match reader.read(&mut buffer[..wanted]) {
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    result => result?,
                };
                if count == 0 {
                    break;
                }
                let needed = prefix.len() + count;
                if needed > prefix.capacity() {
                    let capacity = needed
                        .max(prefix.capacity().saturating_mul(2))
                        .min(probe_size_bytes);
                    prefix
                        .try_reserve_exact(capacity - prefix.len())
                        .map_err(|_| Error::Other("Cannot allocate object probe".into()))?;
                }
                prefix.extend_from_slice(&buffer[..count]);
            }
            if prefix.len() as u64 <= super::objects::MAX_OBJECT_BODY_BYTES {
                self.check_live()?;
                self.body.size = prefix.len() as u64;
                if !prefix.is_empty() {
                    self.seal_new_unit(prefix)?;
                }
                self.complete = true;
                return Ok(self);
            }
        }
        // The leading bytes decide the content type and the derived
        // attributes; the content-unit boundary after an embedded preview keeps
        // the preview in a small unit of its own.
        let mut reader = io::Cursor::new(prefix).chain(reader);
        let mut head = Vec::new();
        (&mut reader)
            .take(crate::core::attributes::HEAD_WINDOW_BYTES as u64)
            .read_to_end(&mut head)?;
        let analysis = crate::core::attributes::analyze(&head);
        if matches!(self.chunker, ChunkingStrategy::Automatic) {
            // The object probe disproves a hint promising its single-unit profile.
            let hint = self
                .size_hint_bytes
                .filter(|size| !object || *size > super::objects::MAX_OBJECT_BODY_BYTES);
            let namespace = if object {
                crate::core::index::NamespaceKind::Object
            } else {
                crate::core::index::NamespaceKind::Path
            };
            self.chunker =
                crate::core::chunking::strategy::select(hint, &analysis.content_type, namespace);
        }
        self.body.apply_analysis(&analysis);
        if let ContentType::Given(content_type) = &self.content_type {
            self.body.content_type.clone_from(content_type);
        }
        let first = (!object)
            .then_some(analysis.preview)
            .flatten()
            .and_then(|preview| usize::try_from(preview.end()).ok())
            .filter(|end| (1..=head.len().min(self.chunker.max_chunk_size_bytes())).contains(end))
            .map(|end| {
                let rest = head.split_off(end);
                std::mem::replace(&mut head, rest)
            });
        let chunks = self
            .chunker
            .read_chunks(io::Cursor::new(head).chain(reader))?;
        let mut budget = write_options::ContentUnitBudget::new(self.content_max_units);
        for (index, chunk) in first.map(Ok).into_iter().chain(chunks).enumerate() {
            self.check_live()?;
            let chunk = chunk?;
            let chunk_len = chunk.len() as u64;
            // A unit is named by its plaintext: an unchanged unit has the
            // same identity, whatever epoch its ciphertext is under.
            let id = self.keys.unit_id(&chunk)?;
            // The previous version's unit at this position lies with this
            // file's packs; any other copy may belong to another file.
            let same_position = self
                .reusable
                .as_ref()
                .and_then(|old| old.units.get(index))
                .is_some_and(|candidate| candidate.id == id);
            let referenced = !self.sealed.contains(&id)
                && self.reference_existing(id, &chunk, !same_position)?;
            if referenced {
                let plain_len = u32::try_from(chunk.len())
                    .map_err(|_| Error::Other("Content unit exceeds the format limit".into()))?;
                self.body.units.push(UnitRef { id, plain_len });
            } else {
                self.seal_named_unit(id, chunk)?;
            }
            budget.push(&self.body.units[index])?;
            // A full leaf page goes out now, in its own segment, so the
            // version commit carries only the last page and the root.
            if !self.local
                && self.body.units.len() % crate::core::index::manifest::MANIFEST_LEAF_MAX_UNITS
                    == 0
            {
                self.publish_full_leaf()?;
            }
            self.body.size = self
                .body
                .size
                .checked_add(chunk_len)
                .ok_or_else(|| Error::Other("File exceeds format size limit".into()))?;
        }
        self.check_live()?;
        self.complete = true;
        Ok(self)
    }
}

impl Vault {
    /// Reject new full-file writes, finish already admitted writes, then lock.
    /// Unlike immediate [`Vault::close`], this waits through reader consumption
    /// and publication by every clone's [`Vault::write_from_reader`]. A separately
    /// prepared [`StagedWrite`] is not admitted work and remains revocable.
    pub fn close_after_streaming_writes(self) -> Result<()> {
        let writes = self.writes.clone();
        writes.close()?;
        self.close()
    }

    /// Snapshot encryption choices and pin reusable units without consuming input.
    pub fn prepare_write(&self, path: &str) -> Result<StagedWrite> {
        self.prepare_write_with(path, ContentType::Detect, Publish::Rules)
    }

    /// Like [`Self::prepare_write`] with an explicit content type;
    /// [`Publish::Force`] publishes a new file that the local-only rules would
    /// keep on this device.
    pub fn prepare_write_with(
        &self,
        path: &str,
        content_type: ContentType,
        publish: Publish,
    ) -> Result<StagedWrite> {
        let audit = self.audit_scope(crate::core::audit::AuditOperation::Write, false)?;
        let result = audit.run(|| self.prepare_write_body(path, content_type, publish));
        finish_staging(audit, result)
    }

    fn prepare_write_body(
        &self,
        path: &str,
        content_type: ContentType,
        publish: Publish,
    ) -> Result<StagedWrite> {
        content_type.validate()?;
        let mut inner = self.lock_inner()?;
        inner.require_enrollment_anchor()?;
        handles::collect_closed_locked(&mut inner);
        let path = destination_path(&inner, path)?;
        let (previous_body, previous_file, local) = match inner.locate_file(&path)? {
            Some(Located::Shared(live)) => (
                live.current.record.content().cloned(),
                Some(live.file),
                false,
            ),
            Some(Located::Local(entry)) if publish == Publish::Rules => {
                (entry.body.clone(), Some(entry.id), true)
            }
            // A forced publication replaces the local-only file; the commit
            // releases it because a published file now holds the path.
            Some(Located::Local(_)) => (None, None, false),
            None => {
                let directory = local_entries::by_path(&inner.db.read()?, &path)?
                    .is_some_and(|entry| entry.is_directory());
                if directory {
                    return Err(Error::IsDirectory);
                }
                let local = inner.places_local_only(&path, false, publish)?;
                (None, None, local)
            }
        };
        let mut body = inner.new_body(inner.clock.now_ns(), false);
        if let Some(previous) = &previous_body {
            body.attributes.clone_from(&previous.attributes);
        }
        let reusable = previous_body
            .as_ref()
            .filter(|old| old.subtree == body.subtree)
            .cloned();
        if let Some(old) = &reusable {
            body.executable = old.executable;
        }
        let keys = inner.unit_keys(&body)?.for_local(local);
        if let Some(old) = &reusable {
            inner
                .cas
                .retain_staged_chunks(&old.units.iter().map(|unit| unit.id).collect::<Vec<_>>())?;
        }
        Ok(StagedWrite {
            object_identity: None,
            path,
            file: previous_file,
            local,
            owner: Arc::downgrade(&self.inner),
            cas: inner.cas.clone(),
            packs: Some(super::remote_packs::WritePackBuilder::new(
                self.path.clone(),
                inner.staging_space.clone(),
                inner.write_options.remote_packs,
                true,
            )),
            live: inner.content_access_live.clone(),
            epoch: inner.current_epoch,
            chunker: inner.chunker.clone(),
            size_hint_bytes: inner.write_options.size_hint_bytes,
            content_max_units: inner.write_options.content_max_units,
            body,
            content_type,
            keys,
            reusable,
            sealed: std::collections::HashSet::new(),
            borrowed: std::collections::HashMap::new(),
            complete: false,
            audit: None,
            #[cfg(test)]
            on_publication: None,
        })
    }

    /// Stage a raw-key object; up to 16 MiB stays one unit without sniffing.
    /// Larger bodies stream through the selected writer profile without preview splitting.
    pub fn prepare_object_write(&self, key: &[u8]) -> Result<StagedWrite> {
        let identity = crate::core::index::ObjectIdentity::object(key)?;
        let inner = self.lock_inner()?;
        inner.require_enrollment_anchor()?;
        let file = inner.object_file_id(&identity)?;
        super::objects::object_state(&inner.db.read()?, file, &identity)?;
        let body = inner.new_body(inner.clock.now_ns(), false);
        let keys = inner.unit_keys(&body)?;
        Ok(StagedWrite {
            object_identity: Some(identity),
            path: String::new(),
            file: Some(file),
            local: false,
            owner: Arc::downgrade(&self.inner),
            cas: inner.cas.clone(),
            packs: Some(super::remote_packs::WritePackBuilder::new(
                self.path.clone(),
                inner.staging_space.clone(),
                inner.write_options.remote_packs,
                true,
            )),
            live: inner.content_access_live.clone(),
            epoch: inner.current_epoch,
            chunker: inner.chunker.clone(),
            size_hint_bytes: inner.write_options.size_hint_bytes,
            content_max_units: inner.write_options.content_max_units,
            body,
            content_type: ContentType::Detect,
            keys,
            reusable: None,
            sealed: std::collections::HashSet::new(),
            borrowed: std::collections::HashMap::new(),
            complete: false,
            audit: None,
            #[cfg(test)]
            on_publication: None,
        })
    }

    /// Stage a replacement for an existing FileId. A concurrent move or path
    /// reuse may require a retry, but can never redirect this write to another file.
    pub fn prepare_write_file_id(
        &self,
        file: &FileId,
        content_type: ContentType,
    ) -> Result<StagedWrite> {
        let audit = self.audit_scope(crate::core::audit::AuditOperation::Write, false)?;
        let result = audit.run(|| {
            let path = {
                let inner = self.lock_inner()?;
                match inner.locate_file_id(file)? {
                    Located::Shared(live) => live.state.path,
                    Located::Local(entry) => entry.path,
                }
            };
            let staged = self.prepare_write_with(&path, content_type, Publish::Rules)?;
            if staged.file != Some(*file) {
                crate::core::audit::scope::observe(Some(*file), None, None, None);
                return Err(Error::ConflictError(
                    "File identity changed during write preparation".into(),
                ));
            }
            Ok(staged)
        });
        finish_staging(audit, result)
    }

    /// Stream a complete replacement for one existing identity, returning its
    /// exact commit receipt. A racing move may fail, but never redirects a write.
    pub fn write_file_id_from_reader<R: std::io::Read>(
        &self,
        file: &FileId,
        reader: R,
        content_type: ContentType,
    ) -> Result<WriteReceipt> {
        self.audited(crate::core::audit::AuditOperation::Write, || {
            let _admission = self.writes.admit()?;
            let staged = self
                .prepare_write_file_id(file, content_type)?
                .read_from_reader(reader)?;
            self.commit_write_receipt(staged)
        })
    }

    /// Publish a completed body in one vault transaction, rejecting stale epochs.
    pub fn commit_write(&self, staged: StagedWrite) -> Result<()> {
        self.commit_write_version(staged).map(drop)
    }

    /// Publish a staged write and return its exact version under the commit lock.
    pub fn commit_write_version(&self, staged: StagedWrite) -> Result<VersionId> {
        self.commit_write_receipt(staged)
            .map(|receipt| receipt.version)
    }

    /// Publish and return exact file/version identities without a later path lookup.
    pub fn commit_write_receipt(&self, mut staged: StagedWrite) -> Result<WriteReceipt> {
        let mut audit = match staged.audit.take() {
            Some(audit) => audit,
            None => self.audit_scope(crate::core::audit::AuditOperation::Write, false)?,
        };
        let result = audit.run(|| self.commit_staged_body(staged, false));
        audit.finish(&result)?;
        result
    }

    /// Commit content and its local view durably, deferring signed publication.
    /// Call `flush_pending_records` at a publication barrier. Controls publish immediately.
    pub fn commit_write_deferred(&self, mut staged: StagedWrite) -> Result<WriteReceipt> {
        let mut audit = match staged.audit.take() {
            Some(audit) => audit,
            None => self.audit_scope(crate::core::audit::AuditOperation::Write, false)?,
        };
        let result = audit.run(|| self.commit_staged_body(staged, true));
        audit.finish(&result)?;
        result
    }

    fn commit_staged_body(
        &self,
        mut staged: StagedWrite,
        caller_driven: bool,
    ) -> Result<WriteReceipt> {
        if !staged.complete {
            return Err(Error::InvalidConfig(
                "Staged write has not reached EOF".into(),
            ));
        }
        if !staged.owner.ptr_eq(&Arc::downgrade(&self.inner)) {
            return Err(Error::Locked(
                "Staged write belongs to another vault instance".into(),
            ));
        }
        let mut inner = self.lock_inner()?;
        staged.check_live()?;
        if staged.epoch != inner.current_epoch {
            return Err(Error::Locked(
                "Staged write uses a retired key epoch".into(),
            ));
        }
        if staged.local {
            return Self::commit_local_write(&mut inner, staged);
        }
        let (file, records) = if let Some(identity) = &staged.object_identity {
            let file = inner.object_file_id(identity)?;
            let tx = inner.db.read()?;
            let previous = super::objects::object_state(&tx, file, identity)?;
            let parents =
                super::bounded_parents(&tx, previous.map(|state| state.heads).unwrap_or_default())?;
            let record = VersionRecord::new_with_identity(
                file,
                parents,
                String::new(),
                VersionBody::Content(staged.body.clone()),
                identity.clone(),
            )?;
            (file, vec![IndexRecord::Version(record)])
        } else {
            let previous = live_file(&inner.db.read()?, &staged.path)?;
            if previous.as_ref().map(|live| live.file) != staged.file {
                return Err(Error::AlreadyExists(
                    "Staged destination identity changed".into(),
                ));
            }
            let (file, identity) = match staged.file {
                Some(file) => (file, path_identity(&inner.db.read()?, file)?),
                None => handles::reserved_identity(&inner, &staged.path)
                    .map(Ok)
                    .unwrap_or_else(|| {
                        inner.new_path_identity(crate::core::index::EntryKind::File)
                    })?,
            };
            let records = conflicts::content_records(
                &inner.db.read()?,
                file,
                &staged.path,
                staged.body.clone(),
                identity,
            )?;
            (file, records)
        };
        let version = records
            .iter()
            .rev()
            .find_map(|record| match record {
                IndexRecord::Version(record)
                    if record.file == file && record.content().is_some() =>
                {
                    Some(record.id)
                }
                _ => None,
            })
            .ok_or_else(|| Error::Corrupted("Staged write has no content version".into()))?;
        staged.recover_unlocated_reused_units(&inner)?;
        let needed = staged.body.units.iter().map(|unit| unit.id).collect();
        let packs = staged
            .packs
            .take()
            .ok_or(Error::Aborted)?
            .prepare(&inner, file, &needed, false)?;
        let mut record_packs = |tx: &WriteTx<'_>| packs.record(tx);
        let preparation = CommitPreparation::AtomicLocal(&mut record_packs);
        let mut published = false;
        let epoch = inner.current_epoch;
        let staged_hashes = staged
            .body
            .units
            .iter()
            .map(|unit| unit.id)
            .collect::<Vec<_>>();
        let publication = || {
            published = true;
            // Durable metadata now owns these references. Disarm cleanup before
            // any fallible pin promotion or post-publication maintenance.
            let units = std::mem::take(&mut staged.body.units);
            #[cfg(test)]
            if let Some(on_publication) = staged.on_publication.take() {
                on_publication();
            }
            if let Err(_error) = staged
                .cas
                .promote_staged_chunks(&units.iter().map(|unit| unit.id).collect::<Vec<_>>())
            {
                tracing::warn!(
                    error_code = "staging_pin_cleanup_failed",
                    "Committed content retains excess staging pins until reopen"
                );
            }
        };
        let result = if caller_driven || inner.write_options.publisher.publish_window_ms != 0 {
            let result = inner.queue_with_preparation(
                records,
                epoch,
                &staged_hashes,
                publication,
                preparation,
                false,
            );
            if !caller_driven && result.is_ok() {
                inner.publisher_signal.request();
            }
            result
        } else {
            inner.commit_with_preparation(
                records,
                None,
                epoch,
                &staged_hashes,
                publication,
                preparation,
            )
        };
        packs.finish(&mut inner, published)?;
        if !published {
            result?;
        } else if let Err(_error) = result {
            tracing::warn!(
                error_code = "post_publication_maintenance_failed",
                "Content committed but post-publication maintenance failed"
            );
        }
        Ok(WriteReceipt {
            file,
            version,
            local_only: false,
        })
    }

    /// Write a batch of published files (`Publish::Force`), parallelizing
    /// chunking/compression/encryption and committing each sub-batch in one
    /// metadata transaction and coalesced staging pack writes.
    pub fn write_files_published_batch(&self, files: &[(&str, &[u8], ContentType)]) -> Result<()> {
        if files.is_empty() {
            return Ok(());
        }
        if files.len() == 1 {
            let (path, data, content_type) = &files[0];
            return self.write_file_with(path, data, content_type.clone(), Publish::Force);
        }
        const MAX_SUB_BATCH: usize = 4096;
        self.audited(crate::core::audit::AuditOperation::Write, || {
            for chunk in files.chunks(MAX_SUB_BATCH) {
                self.write_files_published_sub_batch(chunk)?;
            }
            Ok(())
        })
    }

    fn write_files_published_sub_batch(&self, files: &[(&str, &[u8], ContentType)]) -> Result<()> {
        let _admission = self.writes.admit()?;
        for (_, _, content_type) in files {
            content_type.validate()?;
        }
        let (prep_gen, prepared): (u64, Vec<(StagedWrite, &[u8])>) = {
            let mut inner = self.lock_inner()?;
            inner.require_enrollment_anchor()?;
            handles::collect_closed_locked(&mut inner);
            let prep_gen = inner.db.write_generation();
            let tx = inner.db.read()?;
            let mut seen_paths = std::collections::HashSet::with_capacity(files.len());
            let mut checked_parents: std::collections::HashSet<String> =
                std::collections::HashSet::new();
            let mut key_cache: std::collections::HashMap<(SubtreeId, bool), UnitKeys> =
                std::collections::HashMap::new();
            let mut out = Vec::with_capacity(files.len());
            for (path, data, content_type) in files {
                let path = destination_path(&inner, path)?;
                if !seen_paths.insert(path.clone()) {
                    return Err(Error::InvalidPath(
                        "Duplicate destination path in batch write".into(),
                    ));
                }
                let (previous_body, previous_file) = match live_file(&tx, &path)? {
                    Some(live) => (live.current.record.content().cloned(), Some(live.file)),
                    None => {
                        if local_entries::by_path(&tx, &path)?
                            .is_some_and(|entry| entry.is_directory())
                        {
                            return Err(Error::IsDirectory);
                        }
                        let (parent, _) =
                            crate::core::storage::namespace_index::split_parent(&path);
                        if !checked_parents.contains(parent) {
                            super::directories::note_parent(&tx, &path)?;
                            checked_parents.insert(parent.to_owned());
                        }
                        (None, None)
                    }
                };
                let mut body = inner.new_body(inner.clock.now_ns(), false);
                if let Some(previous) = &previous_body {
                    body.attributes.clone_from(&previous.attributes);
                }
                let reusable = previous_body
                    .as_ref()
                    .filter(|old| old.subtree == body.subtree)
                    .cloned();
                if let Some(old) = &reusable {
                    body.executable = old.executable;
                }
                let cache_key = (body.subtree, false);
                let keys = if let Some(existing) = key_cache.get(&cache_key) {
                    existing.clone_shared()
                } else {
                    let derived = inner.unit_keys(&body)?.for_local(false);
                    let shared = derived.clone_shared();
                    key_cache.insert(cache_key, derived);
                    shared
                };
                if let Some(old) = &reusable {
                    inner.cas.retain_staged_chunks(
                        &old.units.iter().map(|unit| unit.id).collect::<Vec<_>>(),
                    )?;
                }
                let staged = StagedWrite {
                    object_identity: None,
                    path,
                    file: previous_file,
                    local: false,
                    owner: Arc::downgrade(&self.inner),
                    cas: inner.cas.clone(),
                    packs: Some(super::remote_packs::WritePackBuilder::new(
                        self.path.clone(),
                        inner.staging_space.clone(),
                        inner.write_options.remote_packs,
                        true,
                    )),
                    live: inner.content_access_live.clone(),
                    epoch: inner.current_epoch,
                    chunker: inner.chunker.clone(),
                    size_hint_bytes: inner.write_options.size_hint_bytes,
                    content_max_units: inner.write_options.content_max_units,
                    body,
                    content_type: content_type.clone(),
                    keys,
                    reusable,
                    sealed: std::collections::HashSet::new(),
                    borrowed: std::collections::HashMap::new(),
                    complete: false,
                    audit: None,
                    #[cfg(test)]
                    on_publication: None,
                }
                .with_in_memory_body(data.len());
                out.push((staged, *data));
            }
            (prep_gen, out)
        };

        let workers = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1)
            .clamp(1, 16)
            .min(prepared.len());
        let mut staged_items: Vec<StagedWrite> = if workers == 1 {
            prepared
                .into_iter()
                .map(|(staged, data)| staged.read_from_reader(std::io::Cursor::new(data)))
                .collect::<Result<Vec<_>>>()?
        } else {
            let chunk_size = prepared.len().div_ceil(workers);
            let mut work_slices: Vec<Vec<(StagedWrite, &[u8])>> = Vec::with_capacity(workers);
            let mut iter = prepared.into_iter();
            loop {
                let slice: Vec<_> = iter.by_ref().take(chunk_size).collect();
                if slice.is_empty() {
                    break;
                }
                work_slices.push(slice);
            }
            let results: Vec<Result<Vec<StagedWrite>>> = std::thread::scope(|scope| {
                let handles: Vec<_> = work_slices
                    .into_iter()
                    .map(|slice| {
                        scope.spawn(move || {
                            slice
                                .into_iter()
                                .map(|(staged, data)| {
                                    staged.read_from_reader(std::io::Cursor::new(data))
                                })
                                .collect::<Result<Vec<_>>>()
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|handle| handle.join().map_err(|_| Error::Aborted)?)
                    .collect()
            });
            let mut completed = Vec::with_capacity(files.len());
            for group in results {
                completed.extend(group?);
            }
            completed
        };

        let mut inner = self.lock_inner()?;
        let epoch = inner.current_epoch;
        for staged in &mut staged_items {
            staged.check_live()?;
            if staged.epoch != epoch {
                return Err(Error::Locked(
                    "Staged write uses a retired key epoch".into(),
                ));
            }
            if staged.local {
                return Err(Error::InvalidConfig(
                    "Batch published write cannot target local-only files".into(),
                ));
            }
            staged.recover_unlocated_reused_units(&inner)?;
        }
        let mut all_records = Vec::with_capacity(staged_items.len());
        let mut all_staged_hashes = Vec::with_capacity(staged_items.len());
        let mut pack_items = Vec::with_capacity(staged_items.len());
        let unchanged_since_prep = inner.db.write_generation() == prep_gen;
        {
            let tx = inner.db.read()?;
            for staged in &mut staged_items {
                let live_files = if unchanged_since_prep && staged.file.is_none() {
                    Vec::new()
                } else {
                    let live_files = super::live_files_at(&tx, &staged.path)?;
                    if live_files.first().map(|live| live.file) != staged.file {
                        return Err(Error::AlreadyExists(
                            "Staged destination identity changed".into(),
                        ));
                    }
                    live_files
                };
                let (file, identity) = match staged.file {
                    Some(file) => (file, path_identity(&tx, file)?),
                    None => handles::reserved_identity(&inner, &staged.path)
                        .map(Ok)
                        .unwrap_or_else(|| {
                            inner.new_path_identity(crate::core::index::EntryKind::File)
                        })?,
                };
                let records = conflicts::content_records_with_live(
                    &tx,
                    file,
                    &staged.path,
                    staged.body.clone(),
                    identity,
                    live_files,
                )?;
                all_records.extend(records);
                let needed: std::collections::HashSet<[u8; 32]> =
                    staged.body.units.iter().map(|unit| unit.id).collect();
                all_staged_hashes.extend(staged.body.units.iter().map(|unit| unit.id));
                let builder = staged.packs.take().ok_or(Error::Aborted)?;
                pack_items.push((builder, file, needed));
            }
        }
        let packs =
            super::remote_packs::WritePackBatch::prepare_many(&inner, &self.path, pack_items)?;
        let mut record_packs = |tx: &WriteTx<'_>| packs.record(tx);
        let preparation = CommitPreparation::AtomicLocal(&mut record_packs);
        let mut published = false;
        let publication = || {
            published = true;
            for staged in &mut staged_items {
                let units = std::mem::take(&mut staged.body.units);
                if let Err(_error) = staged
                    .cas
                    .promote_staged_chunks(&units.iter().map(|unit| unit.id).collect::<Vec<_>>())
                {
                    tracing::warn!(
                        error_code = "staging_pin_cleanup_failed",
                        "Committed content retains excess staging pins until reopen"
                    );
                }
            }
        };
        let commit_time_ms = inner.clock.now_ms();
        let result = inner.commit_with_preparation(
            all_records,
            Some(commit_time_ms),
            epoch,
            &all_staged_hashes,
            publication,
            preparation,
        );
        packs.finish(&mut inner, published)?;
        if !published {
            result?;
        } else if let Err(_error) = result {
            tracing::warn!(
                error_code = "post_publication_maintenance_failed",
                "Content committed but post-publication maintenance failed"
            );
        }
        Ok(())
    }

    /// Replace or create the single version of a local-only file.
    fn commit_local_write(inner: &mut VaultInner, mut staged: StagedWrite) -> Result<WriteReceipt> {
        let current = local_entries::by_path(&inner.db.read()?, &staged.path)?;
        if current.as_ref().map(|entry| entry.id) != staged.file {
            return Err(Error::AlreadyExists(
                "Staged destination identity changed".into(),
            ));
        }
        let file = current
            .as_ref()
            .map_or_else(|| inner.new_local_file_id(&staged.path), |entry| entry.id);
        staged.recover_unlocated_reused_units(inner)?;
        let needed = staged.body.units.iter().map(|unit| unit.id).collect();
        let packs = staged
            .packs
            .take()
            .ok_or(Error::Aborted)?
            .prepare(inner, file, &needed, true)?;
        let units = std::mem::take(&mut staged.body.units);
        let mut body = staged.body.clone();
        body.units = units.clone();
        let staged_hashes = units.iter().map(|unit| unit.id).collect::<Vec<_>>();
        let outcome = match &current {
            Some(entry) => inner
                .local_replace_with_publication(entry, body, &staged_hashes, Some(&packs), || {})
                .map(|entry| (entry.id, entry.version())),
            None => inner
                .local_create_file_with_packs(&staged.path, body, file, &packs, &staged_hashes)
                .map(|entry| (entry.id, entry.version())),
        };
        let pack_result = packs.finish(inner, outcome.is_ok());
        let (file, version) = match outcome {
            Ok(identities) => identities,
            Err(error) => {
                // The staged references are still ours; hand them back to the guard.
                staged.body.units = units;
                return Err(error);
            }
        };
        if let Err(_error) = staged
            .cas
            .promote_staged_chunks(&units.iter().map(|unit| unit.id).collect::<Vec<_>>())
        {
            tracing::warn!(
                error_code = "staging_pin_cleanup_failed",
                "Committed content retains excess staging pins until reopen"
            );
        }
        pack_result?;
        Ok(WriteReceipt {
            file,
            version,
            local_only: true,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn write_files_published_batch_coalesces_packs_and_reads_back() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        // Pre-populate an existing shared tail and one file to overwrite.
        vault.write_file("existing", b"old body")?;
        let mut owned: Vec<(String, Vec<u8>)> = Vec::new();
        owned.push(("existing".to_owned(), b"new body".to_vec()));
        owned.push(("empty".to_owned(), Vec::new()));
        for i in 0..260u32 {
            let mut body = vec![0u8; 4096 + (i as usize % 512)];
            for (j, byte) in body.iter_mut().enumerate() {
                *byte = ((i as usize).wrapping_mul(31).wrapping_add(j)) as u8;
            }
            owned.push((format!("k-{i:04}"), body));
        }
        let ct = ContentType::Given("application/octet-stream".to_owned());
        let refs: Vec<(&str, &[u8], ContentType)> = owned
            .iter()
            .map(|(path, body)| (path.as_str(), body.as_slice(), ct.clone()))
            .collect();
        vault.write_files_published_batch(&refs)?;

        // Duplicate paths in one batch are rejected without partial writes.
        let dup_err = vault
            .write_files_published_batch(&[("dup", b"a", ct.clone()), ("dup", b"b", ct.clone())]);
        assert!(dup_err.is_err());
        assert!(!vault.exists("dup")?);

        for (path, expected) in &owned {
            assert_eq!(vault.read_file(path)?, *expected, "mismatch for {path}");
        }
        let report = vault.fsck(true)?;
        assert_eq!(report.missing_unit_count, 0);
        assert_eq!(report.namespace_entry_count as usize, owned.len());
        Ok(())
    }

    #[test]
    fn abandoned_stream_removes_its_open_pack() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        let staged = vault
            .prepare_write("abandoned")?
            .read_from_reader(std::io::Cursor::new(b"abandoned stream"))?;
        let path = root.path().join("staging");
        assert_eq!(std::fs::read_dir(&path)?.count(), 1);
        drop(staged);
        assert_eq!(std::fs::read_dir(path)?.count(), 0);
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        assert_eq!(tx.row_count(Table::OpenStagingPacks)?, 0);
        assert_eq!(tx.row_count(Table::OpenStagingUnits)?, 0);
        Ok(())
    }

    #[test]
    fn committed_memory_and_streamed_bodies_record_open_pack_ranges() -> Result<()> {
        use crate::core::wire::metadata_generated::LocalOpenStagingUnit;

        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        vault.write_file("first", b"first shared body")?;
        vault.write_file("second", b"second shared body")?;
        vault.write_from_reader("streamed", std::io::Cursor::new(b"streamed body"))?;
        let bodies = ["first", "second", "streamed"];
        let units: Vec<_> = bodies
            .iter()
            .map(|name| vault.content_units(name))
            .collect::<Result<_>>()?;
        let ciphertexts = units
            .iter()
            .map(|units| {
                vault
                    .get_cached_ciphertext(&units[0])?
                    .ok_or(Error::ContentUnavailable)
            })
            .collect::<Result<Vec<_>>>()?;
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        // A small streamed body is read back once at its end and joins
        // the same shared tail as the bodies written from memory.
        assert_eq!(tx.row_count(Table::OpenStagingPacks)?, 1);
        assert_eq!(tx.row_count(Table::OpenStagingUnits)?, 3);
        let mut names = Vec::new();
        for (hash, ciphertext) in units.iter().map(|units| units[0]).zip(ciphertexts) {
            let rows = tx.range_raw(Table::OpenStagingUnits, &hash, None, 1)?;
            let key = &rows.first().ok_or(Error::Aborted)?.0;
            assert_eq!(&key[..32], &hash);
            let row = tx
                .get_sealed::<LocalOpenStagingUnit>(Table::OpenStagingUnits, key)?
                .ok_or(Error::Aborted)?;
            let name = std::str::from_utf8(&key[32..]).map_err(|_| Error::Aborted)?;
            let pack = std::fs::read(root.path().join("staging").join(name))?;
            let start = row.offset_bytes as usize;
            let end = start + row.length_bytes as usize;
            assert_eq!(pack[start..end], ciphertext);
            names.push(name.to_owned());
        }
        assert_eq!(names[0], names[1]);
        assert_eq!(names[0], names[2]);
        Ok(())
    }

    #[test]
    fn close_clears_content_keys_retained_by_read_snapshots_and_unconsumed_stages() {
        let root = tempfile::tempdir().unwrap();
        let vault = Vault::create(root.path(), "password").unwrap();
        vault
            .write_file("file", b"retained content key fixture")
            .unwrap();
        let handle = vault.open_file_handle("file").unwrap();
        let snapshot = handle.read_snapshot().unwrap();
        let staged = vault.prepare_write("file").unwrap();
        let keys: Vec<_> = vault
            .lock_inner()
            .unwrap()
            .content_keys
            .lock()
            .unwrap()
            .iter()
            .filter_map(std::sync::Weak::upgrade)
            .collect();
        assert!(keys.len() >= 2);
        assert!(keys.iter().all(|key| !key.is_cleared()));
        vault.clone().close().unwrap();
        assert!(keys.iter().all(|key| key.is_cleared()));
        assert!(keys.iter().all(|key| key.borrow().is_err()));
        let mut output = Vec::new();
        assert!(matches!(
            snapshot.read_to_writer(&mut output),
            Err(Error::Locked(_))
        ));
        assert!(output.is_empty());
        assert!(matches!(
            staged.read_from_reader(io::Cursor::new(b"new value")),
            Err(Error::Locked(_))
        ));
    }

    #[test]
    fn dropping_the_last_vault_clears_keys_in_an_unconsumed_stage() {
        let root = tempfile::tempdir().unwrap();
        let vault = Vault::create(root.path(), "password").unwrap();
        let staged = vault.prepare_write("file").unwrap();
        let keys = staged.keys.revocable_keys();
        assert!(!keys.is_empty());
        drop(vault);
        assert!(keys.iter().all(|key| key.is_cleared()));
        assert!(matches!(
            staged.read_from_reader(io::Cursor::new(b"new value")),
            Err(Error::Locked(_))
        ));
    }
    use crate::core::index::retirement::DAY_MS;
    use std::{
        io,
        sync::atomic::{AtomicU64, Ordering},
    };

    const UNIT: usize = 32;
    struct ClockAt(AtomicU64);
    impl Clock for ClockAt {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    fn fixed(vault: &Vault) {
        vault
            .set_write_options(VaultWriteOptions {
                chunking: ChunkingStrategy::Fixed {
                    chunk_size_bytes: UNIT,
                },
                ..VaultWriteOptions::default()
            })
            .unwrap();
    }

    struct AtBoundary<F> {
        bytes: io::Cursor<Vec<u8>>,
        action: Option<F>,
        fail: bool,
    }
    impl<F: FnOnce()> Read for AtBoundary<F> {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            if self.bytes.position() == (2 * UNIT) as u64 {
                if let Some(action) = self.action.take() {
                    action();
                    if self.fail {
                        return Err(io::Error::other("source disconnected"));
                    }
                }
            }
            self.bytes.read(output)
        }
    }

    #[test]
    fn staged_new_and_reusable_units_survive_mid_read_retirement_rebuild_and_eviction() {
        for cancel in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let clock = Arc::new(ClockAt(AtomicU64::new(DAY_MS)));
            let vault = Vault::create_with_clock(root.path(), "pw", clock.clone()).unwrap();
            // A Partial device drops a retired body at its local deadline. A
            // Full one waits for the anchor that selects it, which follows
            // the confirming anchor; reaching it starts a checkpoint shadow,
            // and that waits (Locked) for the staged ciphertext of this read.
            vault.set_role(crate::core::Role::Partial).unwrap();
            fixed(&vault);
            let original: Vec<_> = [vec![1; UNIT], vec![2; UNIT], vec![3; UNIT]].concat();
            let uploaded: Vec<_> = [vec![4; UNIT], vec![2; UNIT], vec![3; UNIT]].concat();
            vault.write_file("file", &original).unwrap();
            let old = vault.head("file").unwrap().version;
            let old_units = vault.content_units("file").unwrap();
            let staged = vault
                .prepare_write("file")
                .unwrap()
                .read_from_reader(AtBoundary {
                    bytes: io::Cursor::new(uploaded.clone()),
                    fail: false,
                    action: Some(|| {
                        // Two units, one new and one reused, have already been sealed.
                        // These mutations also prove input is consumed outside the core lock.
                        vault.write_file("file", b"replacement").unwrap();
                        let sequence = vault
                            .flush_pending_records()
                            .and_then(|_| vault.local_frontier())
                            .unwrap()
                            .into_iter()
                            .find(|row| row.device == vault.device_id().unwrap())
                            .unwrap()
                            .seq;
                        vault.mark_published(sequence).unwrap();
                        vault.purge_version(&old).unwrap();
                        clock.0.store(33 * DAY_MS, Ordering::SeqCst);
                        vault.rebuild_content_references().unwrap();
                        let cas = vault.lock_inner().unwrap().cas.clone();
                        // CAS must protect staging even when the caller supplies no pins.
                        cas.evict_to_budget(0, &Default::default()).unwrap();
                        assert!(cas.get_staged_write_chunk(&old_units[1]).unwrap().is_some());
                    }),
                })
                .unwrap();
            let cas = staged.cas.clone();
            let new = staged.body.units[0].id;
            assert_ne!(new, old_units[0]);
            assert_eq!(staged.body.units[1].id, old_units[1]);
            assert!(
                !cas.has_cached_chunk(&new).unwrap(),
                "The builder owns its unpublished bytes"
            );
            assert!(cas.get_staged_write_chunk(&old_units[1]).unwrap().is_some());
            if cancel {
                drop(staged);
                assert!(cas.get_staged_write_chunk(&new).unwrap().is_none());
                assert!(cas.get_staged_write_chunk(&old_units[1]).unwrap().is_none());
                assert_eq!(cas.get_ref_count(&new).unwrap(), 0);
                assert_eq!(cas.get_ref_count(&old_units[1]).unwrap(), 0);
            } else {
                vault.commit_write(staged).unwrap();
                // The old version is retired; both newly committed references
                // must be exactly one before any further repair rebuild.
                assert_eq!(cas.get_ref_count(&new).unwrap(), 1);
                assert_eq!(cas.get_ref_count(&old_units[1]).unwrap(), 1);
                vault.rebuild_content_references().unwrap();
                assert_eq!(vault.read_file("file").unwrap(), uploaded);
            }
        }
    }

    #[test]
    fn failed_reader_and_failed_commit_release_staging_without_changing_existing_content() {
        let root = tempfile::tempdir().unwrap();
        let vault = Vault::create(root.path(), "pw").unwrap();
        fixed(&vault);
        vault.write_file("file", &vec![1; 3 * UNIT]).unwrap();
        let before = vault.cached_content_bytes().unwrap();
        let staged = vault
            .prepare_write("file")
            .unwrap()
            .read_from_reader(AtBoundary {
                bytes: io::Cursor::new(vec![2; 3 * UNIT]),
                fail: true,
                action: Some(|| {}),
            });
        assert!(matches!(staged, Err(Error::Io(_))));
        assert_eq!(vault.cached_content_bytes().unwrap(), before);
        assert_eq!(vault.read_file("file").unwrap(), vec![1; 3 * UNIT]);
        let staged = vault
            .prepare_write("directory")
            .unwrap()
            .read_from_reader(&b"new"[..])
            .unwrap();
        let hash = staged.body.units[0].id;
        let cas = staged.cas.clone();
        vault
            .write_file("directory", b"concurrent creation")
            .unwrap();
        assert!(vault.commit_write(staged).is_err());
        assert!(!cas.has_cached_chunk(&hash).unwrap());
        assert_eq!(vault.read_file("file").unwrap(), vec![1; 3 * UNIT]);
    }

    #[test]
    #[allow(clippy::panic)]
    fn durable_publication_disarms_cleanup_before_postcommit_housekeeping_fails() {
        let root = tempfile::tempdir().unwrap();
        let vault = Vault::create(root.path(), "pw").unwrap();
        vault.write_file("history", b"old").unwrap();
        let version = vault.head("history").unwrap().version;
        vault.write_file("history", b"current").unwrap();
        let sequence = vault
            .flush_pending_records()
            .and_then(|_| vault.local_frontier())
            .unwrap()
            .into_iter()
            .find(|row| row.device == vault.device_id().unwrap())
            .unwrap()
            .seq;
        vault.mark_published(sequence).unwrap();
        vault.purge_version(&version).unwrap();
        let mut staged = vault
            .prepare_write("new")
            .unwrap()
            .read_from_reader(&b"durable upload"[..])
            .unwrap();
        let cas = staged.cas.clone();
        let hash = staged.body.units[0].id;
        staged.on_publication = Some(Box::new(move || {
            // Poison only this fixture's CAS after metadata publication, forcing
            // both staging promotion and the retirement maintenance to fail.
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = cas.allow_live_units_after_commit(&Default::default(), || {
                    panic!("injected post-publication CAS failure")
                });
            }));
            assert!(result.is_err());
        }));
        assert!(vault.commit_write(staged).is_ok());
        // Durable counts and runtime pins remain observable without the poisoned physical-state mutex.
        assert_eq!(
            vault
                .lock_inner()
                .unwrap()
                .cas
                .get_ref_count(&hash)
                .unwrap(),
            1
        );
        vault.close().unwrap();
        let reopened = Vault::open(root.path(), "pw").unwrap();
        assert_eq!(reopened.read_file("new").unwrap(), b"durable upload");
    }

    #[test]
    fn stale_path_identity_rejects_commit_after_rename_and_path_reuse() {
        for replace in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let vault = Vault::create(root.path(), "pw").unwrap();
            vault.write_file("file", b"original").unwrap();
            let identity = vault.head("file").unwrap().file;
            let staged = vault
                .prepare_write("file")
                .unwrap()
                .read_from_reader(&b"upload"[..])
                .unwrap();
            vault.move_file("file", "moved").unwrap();
            if replace {
                vault.write_file("file", b"replacement").unwrap();
            }
            assert!(matches!(
                vault.commit_write(staged),
                Err(Error::AlreadyExists(_))
            ));
            assert_eq!(vault.head("moved").unwrap().file, identity);
            assert_eq!(vault.read_file("moved").unwrap(), b"original");
            if replace {
                assert_eq!(vault.read_file("file").unwrap(), b"replacement");
                assert_ne!(vault.head("file").unwrap().file, identity);
            } else {
                assert!(!vault.exists("file").unwrap());
            }
        }
        let root = tempfile::tempdir().unwrap();
        let vault = Vault::create(root.path(), "pw").unwrap();
        let staged = vault
            .prepare_write("new")
            .unwrap()
            .read_from_reader(&b"upload"[..])
            .unwrap();
        vault.write_file("new", b"concurrent creation").unwrap();
        assert!(matches!(
            vault.commit_write(staged),
            Err(Error::AlreadyExists(_))
        ));
        assert_eq!(vault.read_file("new").unwrap(), b"concurrent creation");
    }

    #[test]
    fn unfinished_closed_wrong_owner_and_changed_epoch_stages_cannot_publish() {
        let root = tempfile::tempdir().unwrap();
        let vault = Vault::create(root.path().join("a"), "pw").unwrap();
        let unfinished = vault.prepare_write("file").unwrap();
        assert!(matches!(
            vault.commit_write(unfinished),
            Err(Error::InvalidConfig(_))
        ));
        let other = Vault::create(root.path().join("b"), "pw").unwrap();
        let staged = vault
            .prepare_write("file")
            .unwrap()
            .read_from_reader(&b"upload"[..])
            .unwrap();
        assert!(matches!(other.commit_write(staged), Err(Error::Locked(_))));
        let peer = {
            let pending = PendingDevice::new("peer").unwrap();
            let bundle = vault.enroll_device(&pending.request().unwrap()).unwrap();
            pending
                .complete(
                    root.path().join("peer"),
                    "pw",
                    &bundle,
                    crate::core::LogicalArtifactLimits::default(),
                )
                .unwrap()
        };
        let staged = vault
            .prepare_write("file")
            .unwrap()
            .read_from_reader(&b"upload"[..])
            .unwrap();
        vault.revoke_device(peer.device_id().unwrap()).unwrap();
        assert!(matches!(vault.commit_write(staged), Err(Error::Locked(_))));
        assert!(!vault.exists("file").unwrap());
        let staged = vault
            .prepare_write("file")
            .unwrap()
            .read_from_reader(&b"upload"[..])
            .unwrap();
        vault.clone().close().unwrap();
        assert!(matches!(vault.commit_write(staged), Err(Error::Locked(_))));
        drop(vault);
        let reopened = Vault::open(root.path().join("a"), "pw").unwrap();
        assert!(!reopened.exists("file").unwrap());
    }
}
