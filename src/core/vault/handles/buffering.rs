//! Per-open plaintext patches over an immutable, privately pinned CAS body.

use super::super::{IndexRecord, VersionBody, path_version, remote_packs::WritePackBatch};
use super::*;
use std::collections::HashSet;
use std::io::Read;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;
mod overlay;
mod stream;

struct Patch {
    offset_bytes: u64,
    data: Zeroizing<Vec<u8>>,
}

#[derive(Default)]
pub(super) struct BufferedWrite {
    snapshot: Option<ReadSnapshot>,
    patches: Vec<Patch>,
    retained_bytes: usize,
    size_bytes: u64,
    mtime_ns: i64,
    rewrite_end_bytes: Option<u64>,
    last_write: Option<Instant>,
    original_hashes: HashSet<[u8; 32]>,
    dirty_ranges: std::collections::BTreeMap<u64, u64>,
    base_version: Option<VersionId>,
    truncated: bool,
    authenticated_units: HashSet<[u8; 32]>,
    sealed_dirty_units: usize,
    layout: stream::Layout,
}

/// Insert one range into a map of merged, sorted ranges.
fn merge_range(
    ranges: &mut std::collections::BTreeMap<u64, u64>,
    mut start_bytes: u64,
    mut end_bytes: u64,
) {
    if let Some((&start, &end)) = ranges.range(..=start_bytes).next_back() {
        if end >= start_bytes {
            ranges.remove(&start);
            start_bytes = start;
            end_bytes = end_bytes.max(end);
        }
    }
    while let Some((&start, &end)) = ranges.range(start_bytes..).next() {
        if start > end_bytes {
            break;
        }
        ranges.remove(&start);
        end_bytes = end_bytes.max(end);
    }
    ranges.insert(start_bytes, end_bytes);
}

impl BufferedWrite {
    pub(super) fn initialize(&mut self, inner: &mut VaultInner, owner: &HandleOwner) -> Result<()> {
        if self.snapshot.is_none() {
            refresh_locked(inner, owner.inode_id)?;
            let entry = entry_mut(inner, owner.inode_id)?;
            if entry.read_only {
                return Err(Error::PermissionDenied(
                    "A conflict view is read-only".into(),
                ));
            }
            let body = entry.snapshot.clone();
            self.base_version = Some(entry.version);
            self.size_bytes = body.size;
            self.mtime_ns = body.mtime_ns;
            self.rewrite_end_bytes = Some(0);
            self.original_hashes = body.units.iter().map(|unit| unit.id).collect();
            self.snapshot = Some(pin_read_snapshot_locked(inner, &owner.inner, body, false)?);
        }
        Ok(())
    }

    fn note_range(&mut self, start_bytes: u64, end_bytes: u64) {
        merge_range(&mut self.dirty_ranges, start_bytes, end_bytes);
    }

    fn publication_due(&self, max_units: usize) -> bool {
        self.sealed_dirty_units != 0 && self.sealed_dirty_units >= max_units / 2
    }

    fn authenticate_patch(
        &mut self,
        inner: &VaultInner,
        start_bytes: u64,
        end_bytes: u64,
    ) -> Result<()> {
        if self.original_hashes.is_empty() {
            return Ok(());
        }
        let body = &self
            .snapshot
            .as_ref()
            .ok_or_else(|| Error::Corrupted("Dirty snapshot missing".into()))?
            .body;
        let mut offset_bytes = 0;
        let mut keys = None;
        for (index, unit) in body.units.iter().enumerate() {
            let end = offset_bytes + u64::from(unit.plain_len);
            let intersects = start_bytes < end && end_bytes > offset_bytes;
            let extends_tail = index + 1 == body.units.len()
                && end_bytes > body.size
                && (unit.plain_len as usize) < inner.write_options.storage.mutation_unit_size_bytes;
            if (intersects || extends_tail)
                && self.original_hashes.contains(&unit.id)
                && !self.authenticated_units.contains(&unit.id)
            {
                if keys.is_none() {
                    keys = Some(inner.unit_keys(body)?);
                }
                super::super::read_unit(
                    &inner.cas,
                    body,
                    index,
                    keys.as_ref().ok_or(Error::Aborted)?,
                )?;
                self.authenticated_units.insert(unit.id);
            }
            offset_bytes = end;
        }
        Ok(())
    }

    /// Sealing changes only this description's private body, never a Version.
    fn seal(&mut self, inner: &mut VaultInner, owner: &HandleOwner) -> Result<()> {
        self.seal_with(inner, owner, Seal::Complete)
    }

    fn seal_with(&mut self, inner: &mut VaultInner, owner: &HandleOwner, mode: Seal) -> Result<()> {
        let finish = mode == Seal::Finish;
        let limit_bytes = inner.write_options.handle_dirty_max_bytes;
        collect_closed_locked(inner);
        let Some(previous) = &self.snapshot else {
            return Ok(());
        };
        if self.patches.is_empty()
            && previous.body.size == self.size_bytes
            && !(finish && self.layout.needs_finish())
        {
            return Ok(());
        }
        owner.live.check()?;
        let patches = self
            .patches
            .iter()
            .map(|patch| {
                (
                    patch.offset_bytes,
                    patch.offset_bytes + patch.data.len() as u64,
                    patch.data.as_slice(),
                )
            })
            .collect::<Vec<_>>();
        // A limit seal may keep reordered stream writes, up to twice the
        // byte limit in total, until the missing ones arrive.
        let partial = match mode {
            Seal::Partial { incoming_bytes } => Some(stream::PartialSeal {
                min_progress_bytes: (limit_bytes / 8) as u64,
                max_remaining_bytes: limit_bytes,
                may_defer: self.retained_bytes + incoming_bytes <= limit_bytes.saturating_mul(2),
            }),
            _ => None,
        };
        // A local-only file names its units with the device-local key.
        let local = entry_mut(inner, owner.inode_id)?.local;
        let streamed = self.layout.build(
            inner,
            &previous.body,
            local,
            &patches,
            self.size_bytes,
            finish,
            partial,
        )?;
        let (mutation, stream, sealed_end_bytes) = match streamed {
            stream::StreamBuild::Defer => return Ok(()),
            stream::StreamBuild::Sealed(sealed)
                if sealed.sealed_end_bytes < self.size_bytes
                    && !matches!(mode, Seal::Partial { .. }) =>
            {
                // Writes are still missing (an NFS commit can precede them):
                // seal the stream prefix, then the rest in units of the
                // stream's maximum size, which the late writes fill in place.
                let remaining = patches
                    .iter()
                    .copied()
                    .filter(|(start_bytes, _, _)| *start_bytes >= sealed.sealed_end_bytes)
                    .collect::<Vec<_>>();
                let unit_size_bytes = stream::Layout::Stream(sealed.stream)
                    .max_unit_size_bytes()
                    .unwrap_or_else(|| inner.chunker.max_chunk_size_bytes());
                let prefix = sealed.mutation;
                let rest = range::build_mutations_sized(
                    inner,
                    &prefix.body,
                    local,
                    &remaining,
                    self.size_bytes,
                    unit_size_bytes,
                );
                let kept = rest.as_ref().map_or_else(
                    |_| HashSet::new(),
                    |rest| rest.body.units.iter().map(|unit| unit.id).collect(),
                );
                let (mut new_units, dropped): (Vec<_>, Vec<_>) = prefix
                    .new_units
                    .into_iter()
                    .partition(|unit| kept.contains(&unit.id));
                release_staged_units(inner, &dropped);
                let rest = match rest {
                    Ok(rest) => rest,
                    Err(error) => {
                        release_staged_units(inner, &new_units);
                        return Err(error);
                    }
                };
                new_units.extend(rest.new_units);
                self.layout = stream::Layout::Reordered(unit_size_bytes);
                (
                    range::Mutation {
                        body: rest.body,
                        new_units,
                    },
                    None,
                    self.size_bytes,
                )
            }
            stream::StreamBuild::Sealed(sealed) => (
                sealed.mutation,
                Some(sealed.stream),
                sealed.sealed_end_bytes,
            ),
            stream::StreamBuild::NotStream => {
                if matches!(self.layout, stream::Layout::Stream(_)) {
                    self.layout = stream::Layout::Reordered(
                        self.layout
                            .max_unit_size_bytes()
                            .unwrap_or_else(|| inner.chunker.max_chunk_size_bytes()),
                    );
                }
                let mutation = if let stream::Layout::Reordered(unit_size_bytes) = self.layout {
                    range::build_mutations_sized(
                        inner,
                        &previous.body,
                        local,
                        &patches,
                        self.size_bytes,
                        unit_size_bytes,
                    )?
                } else {
                    range::build_mutations(inner, &previous.body, local, &patches, self.size_bytes)?
                };
                (mutation, None, self.size_bytes)
            }
        };
        range::publish_orphan_locked(inner, &mutation)?;
        let body = Arc::new(mutation.body);
        let snapshot = pin_read_snapshot_locked(inner, &owner.inner, body.clone(), false);
        release_runtime_units(&inner.cas, &body.units);
        let snapshot = snapshot?;
        if let Some(stream) = stream {
            self.layout = stream::Layout::Stream(stream);
        }
        self.sealed_dirty_units = snapshot
            .body
            .units
            .iter()
            .filter(|unit| !self.original_hashes.contains(&unit.id))
            .count();
        self.snapshot = Some(snapshot);
        self.patches
            .retain(|patch| patch.offset_bytes >= sealed_end_bytes);
        self.retained_bytes = self.patches.iter().map(|patch| patch.data.len()).sum();
        if self.patches.is_empty() {
            self.last_write = None;
        }
        Ok(())
    }
}

fn release_staged_units(inner: &VaultInner, units: &[crate::core::index::UnitRef]) {
    if let Err(_error) = inner
        .cas
        .release_staged_chunks(&units.iter().map(|unit| unit.id).collect::<Vec<_>>())
    {
        tracing::warn!(
            error_code = "handle_stream_cleanup_failed",
            "Failed to release unpublished stream units"
        );
    }
}

/// How much of a description's buffered bytes one seal must cover.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Seal {
    /// Every buffered byte, as readers and truncation need.
    Complete,
    /// The byte limit before buffering `incoming_bytes` more: a stream may
    /// keep reordered writes past a gap.
    Partial { incoming_bytes: usize },
    /// The publication barrier: the stream's last chunk is final.
    Finish,
}

impl Vault {
    pub(super) fn new_description(
        &self,
        inner: &mut VaultInner,
        owner: Arc<HandleOwner>,
    ) -> VaultFileHandle {
        let write = Arc::new(Mutex::new(BufferedWrite::default()));
        inner
            .handles
            .descriptions
            .retain(|(_, write)| write.strong_count() != 0);
        inner
            .handles
            .descriptions
            .push((Arc::downgrade(&owner), Arc::downgrade(&write)));
        let mut file = VaultFileHandle {
            owner,
            write,
            vault: self.clone(),
            _release: None,
        };
        file._release = Some(Arc::new(ReleaseOnDrop { file: file.clone() }));
        file
    }
}

/// Shared only by public clones, independent of the idle worker's temporary pins.
pub(super) struct ReleaseOnDrop {
    file: VaultFileHandle,
}
impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        if self.file.owner.live.check().is_err() {
            return;
        }
        let dirty = self
            .file
            .write
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .snapshot
            .is_some();
        if dirty {
            if let Err(error) = self.file.flush() {
                tracing::warn!(
                    event_code = "handle_release_failed",
                    %error,
                    "Last handle release failed to publish buffered writes"
                );
            }
        }
    }
}

impl VaultFileHandle {
    pub(super) fn buffer_mutation(
        &self,
        offset_bytes: Option<u64>,
        data: Option<&[u8]>,
        truncated_size_bytes: Option<u64>,
    ) -> Result<u64> {
        let _admission = self.owner.io.admit()?;
        let mut write = self
            .write
            .lock()
            .map_err(|_| Error::Locked("Handle write lock poisoned".into()))?;
        let mut inner = self.lock()?;
        inner.require_enrollment_anchor()?;
        refresh_locked(&mut inner, self.owner.inode_id)?;
        let entry = entry_mut(&mut inner, self.owner.inode_id)?;
        if entry.read_only {
            return Err(Error::PermissionDenied(
                "A conflict view is read-only".into(),
            ));
        }
        let visible_size_bytes = if write.snapshot.is_some() {
            write.size_bytes
        } else {
            entry.snapshot.size
        };
        if data.is_some_and(|data| data.is_empty())
            || truncated_size_bytes == Some(visible_size_bytes)
        {
            return Ok(offset_bytes.unwrap_or(visible_size_bytes));
        }
        // Refuse new bytes while publication could only fail for space, so the
        // write call itself reports it; a mount may not deliver errors on close.
        if data.is_some() && !inner.staging_space.admits_writes()? {
            return Err(Error::StorageFull);
        }
        let was_dirty = write.snapshot.is_some();
        write.initialize(&mut inner, &self.owner)?;
        let offset_bytes = offset_bytes.unwrap_or(write.size_bytes);
        if let Some(data) = data {
            crate::core::audit::scope::input(data.len() as u64);
            crate::core::audit::scope::range(offset_bytes, data.len() as u64);
            let end_bytes = offset_bytes
                .checked_add(data.len() as u64)
                .ok_or_else(|| Error::InvalidConfig("Write range exceeds u64".into()))?;
            if !data.is_empty() {
                if let Err(error) = write.authenticate_patch(&inner, offset_bytes, end_bytes) {
                    if !was_dirty {
                        *write = BufferedWrite::default();
                    }
                    return Err(error);
                }
                write.note_range(offset_bytes, end_bytes);
                let size_bytes = write.size_bytes;
                let BufferedWrite {
                    snapshot, layout, ..
                } = &mut *write;
                let body = &snapshot
                    .as_ref()
                    .ok_or_else(|| Error::Corrupted("Dirty snapshot missing".into()))?
                    .body;
                layout.note_write(&inner, body, size_bytes, offset_bytes, end_bytes);
                if write.rewrite_end_bytes != Some(offset_bytes) {
                    write.rewrite_end_bytes = None;
                } else {
                    write.rewrite_end_bytes = Some(end_bytes);
                }
                // Split even one unusually large caller buffer at the configured bound.
                let limit_bytes = inner.write_options.handle_dirty_max_bytes;
                let mut position_bytes = offset_bytes;
                for part in data.chunks(limit_bytes) {
                    if write.retained_bytes + part.len() > limit_bytes {
                        let incoming_bytes = part.len();
                        write.seal_with(
                            &mut inner,
                            &self.owner,
                            Seal::Partial { incoming_bytes },
                        )?;
                    }
                    write.patches.push(Patch {
                        offset_bytes: position_bytes,
                        data: Zeroizing::new(part.to_vec()),
                    });
                    write.retained_bytes += part.len();
                    position_bytes += part.len() as u64;
                    write.size_bytes = write.size_bytes.max(position_bytes);
                    write.last_write = Some(Instant::now());
                    if write.retained_bytes >= limit_bytes {
                        write.seal_with(
                            &mut inner,
                            &self.owner,
                            Seal::Partial { incoming_bytes: 0 },
                        )?;
                    }
                }
            }
        }
        if let Some(size_bytes) = truncated_size_bytes {
            write.seal(&mut inner, &self.owner)?;
            let previous_size_bytes = write.size_bytes;
            write.size_bytes = size_bytes;
            if let Err(error) = write.seal(&mut inner, &self.owner) {
                write.size_bytes = previous_size_bytes;
                if !was_dirty {
                    *write = BufferedWrite::default();
                }
                return Err(error);
            }
            write.truncated = true;
            if size_bytes == 0 {
                write.original_hashes.clear();
            }
            // An emptied body starts a new stream; any other length is a mutation.
            write.layout = if size_bytes == 0 {
                stream::Layout::Unstarted
            } else {
                stream::Layout::Mutation
            };
            write.rewrite_end_bytes = (size_bytes == 0).then_some(0);
            write.last_write = Some(Instant::now());
        }
        write.mtime_ns = inner.clock.now_ns();
        let file = entry_mut(&mut inner, self.owner.inode_id)?.file;
        crate::core::audit::scope::observe(Some(file), None, None, Some(write.size_bytes));
        inner.publisher_signal.request();
        let publish = write.publication_due(inner.write_options.content_max_units);
        drop(inner);
        drop(write);
        if publish {
            self.flush_buffered()?;
        }
        Ok(offset_bytes)
    }

    /// Publish this open description's dirty bytes. Other opens see them afterward.
    pub fn flush(&self) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Write, || {
            self.flush_buffered()
        })
    }

    fn flush_buffered(&self) -> Result<()> {
        let space = self.lock()?.staging_space.clone();
        space.retry(|| self.flush_buffered_once())
    }

    fn flush_buffered_once(&self) -> Result<()> {
        let _admission = self.owner.io.admit()?;
        let mut write = self
            .write
            .lock()
            .map_err(|_| Error::Locked("Handle write lock poisoned".into()))?;
        if write.snapshot.is_none() {
            drop(self.lock()?);
            return Ok(());
        }
        let (file, linked, local, path, provisional, snapshot, rewrite, sealed_layout) = {
            let mut inner = self.lock()?;
            write.seal_with(&mut inner, &self.owner, Seal::Finish)?;
            refresh_locked(&mut inner, self.owner.inode_id)?;
            let entry = entry_mut(&mut inner, self.owner.inode_id)?;
            let (file, linked, local, path, provisional) = (
                entry.file,
                entry.linked,
                entry.local,
                entry.path.clone(),
                entry.provisional_identity.is_some(),
            );
            // A stream sealed at full-write boundaries over the unchanged
            // base publishes its sealed units; other rewrites are restreamed.
            let sealed_layout = write.layout.exact() && write.base_version == Some(entry.version);
            let body = &write
                .snapshot
                .as_ref()
                .ok_or_else(|| Error::Corrupted("Dirty snapshot missing".into()))?
                .body;
            collect_closed_locked(&mut inner);
            let snapshot =
                pin_read_snapshot_locked(&mut inner, &self.owner.inner, body.clone(), true)?;
            (
                file,
                linked,
                local,
                path,
                provisional,
                snapshot,
                write.rewrite_end_bytes == Some(write.size_bytes),
                sealed_layout,
            )
        };
        if linked && rewrite {
            let staged = if provisional {
                self.vault.prepare_write(&path)?
            } else {
                self.vault
                    .prepare_write_file_id(&file, super::super::ContentType::Detect)?
            };
            let staged = if sealed_layout && staged.can_adopt(&snapshot.body) {
                staged.adopt_sealed_body(&snapshot.body)?
            } else {
                staged
                    .with_size_hint_bytes(None)
                    .read_from_reader(SnapshotReader::new(snapshot)?)?
            };
            self.vault.commit_write(staged)?;
        } else {
            let mut inner = self.lock()?;
            refresh_locked(&mut inner, self.owner.inode_id)?;
            let entry = entry_mut(&mut inner, self.owner.inode_id)?;
            if linked && entry.linked {
                let current_version = entry.version;
                let mut retained = write.original_hashes.clone();
                let rebased;
                let body = if !provisional && write.base_version != Some(current_version) {
                    let previous = if local {
                        local_entries::by_id(&inner.db.read()?, &file)?
                            .and_then(|entry| entry.body)
                            .ok_or_else(|| Error::not_found(&path))?
                    } else {
                        live_by_file(&inner, &file)?
                            .ok_or_else(|| Error::not_found(&path))?
                            .body()?
                            .clone()
                    };
                    retained.extend(previous.units.iter().map(|unit| unit.id));
                    let size_bytes = if write.truncated {
                        write.size_bytes
                    } else {
                        write.size_bytes.max(previous.size)
                    };
                    let mut patches =
                        overlay::PrivatePatches::new(&inner, &snapshot, &write.dirty_ranges)?;
                    let mutation = range::build_mutation_with(
                        &inner,
                        &previous,
                        local,
                        &mut patches,
                        size_bytes,
                    )?;
                    range::publish_orphan_locked(&inner, &mutation)?;
                    let body = Arc::new(mutation.body);
                    let captured = pin_read_snapshot_locked(
                        &mut inner,
                        &self.owner.inner,
                        body.clone(),
                        false,
                    );
                    release_runtime_units(&inner.cas, &body.units);
                    rebased = captured?;
                    rebased.body.as_ref().clone()
                } else {
                    snapshot.body.as_ref().clone()
                };
                let new_units = body
                    .units
                    .iter()
                    .filter(|unit| !retained.contains(&unit.id))
                    .cloned()
                    .collect::<Vec<_>>();
                let packs =
                    WritePackBatch::from_cached(&inner, file, &body.units, local, &new_units)?;
                if local {
                    let result = if provisional {
                        inner.local_create_file_with_packs(&path, body, file, &packs, &[])
                    } else {
                        let current = local_entries::by_id(&inner.db.read()?, &file)?
                            .ok_or_else(|| Error::not_found("Open file"))?;
                        inner.local_replace_with_publication(
                            &current,
                            body,
                            &[],
                            Some(&packs),
                            || {},
                        )
                    };
                    packs.finish(&mut inner, result.is_ok())?;
                    result?;
                } else {
                    let records = if provisional {
                        let (file, identity) =
                            reserved_identity(&inner, &path).ok_or_else(|| {
                                Error::ConflictError("Open creation reservation changed".into())
                            })?;
                        super::super::conflicts::content_records(
                            &inner.db.read()?,
                            file,
                            &path,
                            body,
                            identity,
                        )?
                    } else {
                        let live = live_by_file(&inner, &file)?
                            .ok_or_else(|| Error::not_found("Open file"))?;
                        vec![IndexRecord::Version(path_version(
                            &inner.db.read()?,
                            live.file,
                            live.state.heads,
                            live.state.path,
                            VersionBody::Content(body),
                        )?)]
                    };
                    packs.commit_materialized(&mut inner, records)?;
                }
            } else {
                super::super::pin_runtime_units(&inner.cas, &snapshot.body.units)?;
                let entry = entry_mut(&mut inner, self.owner.inode_id)?;
                let old = std::mem::replace(&mut entry.snapshot, snapshot.body.clone());
                entry.audit_content_version = None;
                release_runtime_units(&inner.cas, &old.units);
            }
        }
        *write = BufferedWrite::default();
        Ok(())
    }

    /// Make the description locally durable without forcing signed publication.
    pub fn fsync(&self) -> Result<()> {
        self.flush()
    }

    /// Complete a writable description before dropping its last frontend reference.
    pub fn release(&self) -> Result<()> {
        self.flush()
    }

    pub(super) fn buffered_info(&self) -> Result<Option<(u64, i64)>> {
        let write = self
            .write
            .lock()
            .map_err(|_| Error::Locked("Handle write lock poisoned".into()))?;
        Ok(write
            .snapshot
            .as_ref()
            .map(|_| (write.size_bytes, write.mtime_ns)))
    }

    pub(super) fn buffered_snapshot(&self) -> Result<Option<ReadSnapshot>> {
        let _admission = self.owner.io.admit()?;
        let mut write = self
            .write
            .lock()
            .map_err(|_| Error::Locked("Handle write lock poisoned".into()))?;
        if write.snapshot.is_none() {
            return Ok(None);
        }
        let mut inner = self.lock()?;
        write.seal(&mut inner, &self.owner)?;
        let entry = entry_mut(&mut inner, self.owner.inode_id)?;
        let file = entry.file;
        crate::core::audit::scope::handle(self.owner.audit_id);
        crate::core::audit::scope::observe(Some(file), None, None, Some(write.size_bytes));
        inner.note_server_read(file)?;
        let body = &write
            .snapshot
            .as_ref()
            .ok_or_else(|| Error::Corrupted("Dirty snapshot missing".into()))?
            .body;
        collect_closed_locked(&mut inner);
        pin_read_snapshot_with_cache(
            &mut inner,
            &self.owner.inner,
            body.clone(),
            true,
            Some(&self.owner),
        )
        .map(Some)
    }
}

/// Lifecycle callers drain content admission before taking the vault lock.
pub(in super::super) fn revoke_locked(inner: &mut VaultInner) {
    for (_, write) in &inner.handles.descriptions {
        if let Some(write) = write.upgrade() {
            *write
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = BufferedWrite::default();
        }
    }
    inner.handles.descriptions.clear();
}

/// Read each authenticated private unit once while the streaming writer rechunks it.
struct SnapshotReader {
    snapshot: ReadSnapshot,
    keys: UnitKeys,
    unit_index: usize,
    position_bytes: usize,
    plaintext: Zeroizing<Vec<u8>>,
}
impl SnapshotReader {
    fn new(snapshot: ReadSnapshot) -> Result<Self> {
        let keys = snapshot
            .owner
            .inner
            .lock()
            .map_err(|_| Error::Locked("Vault lock poisoned".into()))?
            .unit_keys(&snapshot.body)?;
        Ok(Self {
            snapshot,
            keys,
            unit_index: 0,
            position_bytes: 0,
            plaintext: Zeroizing::new(Vec::new()),
        })
    }
}
impl Read for SnapshotReader {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        let mut read = || -> Result<usize> {
            self.snapshot.check_unlocked()?;
            if output.is_empty() {
                return Ok(0);
            }
            if self.position_bytes == self.plaintext.len() {
                if self.unit_index == self.snapshot.body.units.len() {
                    return Ok(0);
                }
                self.plaintext = super::super::read_unit(
                    &self.snapshot.cas,
                    &self.snapshot.body,
                    self.unit_index,
                    &self.keys,
                )?;
                self.position_bytes = 0;
                self.unit_index += 1;
            }
            let length_bytes = output.len().min(self.plaintext.len() - self.position_bytes);
            output[..length_bytes].copy_from_slice(
                &self.plaintext[self.position_bytes..self.position_bytes + length_bytes],
            );
            self.position_bytes += length_bytes;
            Ok(length_bytes)
        };
        read().map_err(std::io::Error::other)
    }
}

/// Called outside the vault lock: every description takes its write lock first.
pub(in super::super) fn seal_idle(vault: &Vault) -> Option<Duration> {
    let inner = &vault.inner;
    let (descriptions, age, record_max_bytes) = {
        let mut inner = inner.lock().ok()?;
        if inner.check().is_err() {
            return None;
        }
        inner
            .handles
            .descriptions
            .retain(|(_, write)| write.strong_count() != 0);
        (
            inner.handles.descriptions.clone(),
            Duration::from_millis(inner.write_options.handle_dirty_max_age_ms),
            inner.write_options.content_max_units,
        )
    };
    let mut next = None;
    for (owner, write) in descriptions {
        let (Some(owner), Some(shared_write)) = (owner.upgrade(), write.upgrade()) else {
            continue;
        };
        let Ok(mut write) = shared_write.try_lock() else {
            next = Some(Duration::from_millis(10));
            continue;
        };
        let delay = write
            .last_write
            .map(|last_write| age.saturating_sub(last_write.elapsed()));
        if delay.is_none() && !write.publication_due(record_max_bytes) {
            continue;
        }
        let delay = delay.unwrap_or_default();
        let delay = if delay.is_zero() {
            let Ok(_admission) = owner.io.admit() else {
                continue;
            };
            let result = inner
                .lock()
                .map_err(|_| Error::Locked("Vault lock poisoned".into()))
                .and_then(|mut inner| {
                    inner.check()?;
                    write.seal(&mut inner, &owner)
                });
            if result.is_err() {
                tracing::warn!(
                    event_code = "handle_idle_seal_failed",
                    "Dirty handle bytes remain private for retry"
                );
                Duration::from_secs(1)
            } else if write.publication_due(record_max_bytes) {
                drop(write);
                let file = VaultFileHandle {
                    owner: owner.clone(),
                    write: shared_write.clone(),
                    vault: vault.clone(),
                    _release: None,
                };
                if file.flush().is_ok() {
                    continue;
                }
                Duration::from_secs(1)
            } else {
                continue;
            }
        } else {
            delay
        };
        next = Some(next.map_or(delay, |old: Duration| old.min(delay)));
    }
    next
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::chunking::{Chunker, ChunkingConfig, ChunkingStrategy};

    fn unit_lengths(vault: &Vault, path: &str) -> Result<Vec<u32>> {
        let inner = vault.lock_inner()?;
        let located = inner.locate_or_not_found(path)?;
        Ok(located
            .body()?
            .units
            .iter()
            .map(|unit| unit.plain_len)
            .collect())
    }

    fn text(length_bytes: usize, seed: u64) -> Vec<u8> {
        let mut state = seed | 1;
        (0..length_bytes)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                b' ' + (state % 95) as u8
            })
            .collect()
    }

    fn small_stream_options(vault: &Vault) -> Result<()> {
        let mut options = vault.write_options()?;
        options.handle_dirty_max_bytes = 1024 * 1024;
        options.chunking =
            ChunkingStrategy::FastCdc(ChunkingConfig::new(16 * 1024, 64 * 1024, 256 * 1024));
        vault.set_write_options(options)
    }

    #[test]
    fn sequential_handle_writes_seal_at_streaming_boundaries_across_seals_and_reads() -> Result<()>
    {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        small_stream_options(&vault)?;
        let data = text(5 * 1024 * 1024 + 12_345, 7);
        vault.write_file("put", &data)?;
        let file = vault.open_file_handle_with_options("handle", true, true, true)?;
        for (index, part) in data.chunks(100_000).enumerate() {
            file.write_range((index * 100_000) as u64, part)?;
            if index % 7 == 3 {
                // Reading own bytes seals the provisional tail mid-stream.
                let mut own = Vec::new();
                file.read_range_to_writer(0, u64::MAX, &mut own)?;
                assert_eq!(own, data[..own.len()]);
            }
        }
        let expected = unit_lengths(&vault, "put")?;
        assert!(expected.len() > 20);
        // The private body already holds the final boundaries before publication.
        let private = {
            let mut inner = vault.lock_inner()?;
            let mut write = file.write.lock().map_err(|_| Error::Aborted)?;
            write.seal(&mut inner, &file.owner)?;
            let snapshot = write.snapshot.as_ref().ok_or(Error::Aborted)?;
            snapshot
                .body
                .units
                .iter()
                .map(|unit| unit.plain_len)
                .collect::<Vec<_>>()
        };
        assert_eq!(private.len(), expected.len());
        assert_eq!(private[..private.len() - 1], expected[..expected.len() - 1]);
        file.release()?;
        assert_eq!(vault.read_file("handle")?, data);
        assert_eq!(unit_lengths(&vault, "handle")?, expected);
        assert_eq!(vault.fsck(true)?.staged_reference_count, 0);
        Ok(())
    }

    #[test]
    fn reordered_writes_and_mid_stream_flushes_keep_streaming_boundaries() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        small_stream_options(&vault)?;
        let data = text(5 * 1024 * 1024 + 4_321, 23);
        vault.write_file("put", &data)?;
        // An NFS client sends neighbouring writes concurrently; they arrive swapped.
        let parts = data.chunks(96 * 1024).enumerate().collect::<Vec<_>>();
        let file = vault.open_file_handle_with_options("swapped", true, true, true)?;
        for pair in parts.chunks(2) {
            for (index, part) in pair.iter().rev() {
                file.write_range((index * 96 * 1024) as u64, part)?;
            }
        }
        file.release()?;
        assert_eq!(vault.read_file("swapped")?, data);
        assert_eq!(
            unit_lengths(&vault, "swapped")?,
            unit_lengths(&vault, "put")?
        );

        // A commit in the middle publishes the first part; the rest appends.
        let middle = 2 * 1024 * 1024 + 777;
        let file = vault.open_file_handle_with_options("committed", true, true, true)?;
        file.write_range(0, &data[..middle])?;
        file.fsync()?;
        let mut committed_prefix = unit_lengths(&vault, "committed")?;
        let previous_tail = committed_prefix.pop().ok_or(Error::Aborted)? as usize;
        let rest = data[middle..]
            .chunks(80 * 1024)
            .enumerate()
            .collect::<Vec<_>>();
        for pair in rest.chunks(2) {
            for (index, part) in pair.iter().rev() {
                file.write_range((middle + index * 80 * 1024) as u64, part)?;
            }
        }
        file.release()?;
        assert_eq!(vault.read_file("committed")?, data);
        let strategy = vault.write_options()?.chunking;
        let mut expected = committed_prefix;
        expected.extend(
            strategy
                .chunk(&data[middle - previous_tail..])?
                .iter()
                .map(|chunk| chunk.len() as u32),
        );
        assert_eq!(unit_lengths(&vault, "committed")?, expected);

        // A hole that is never filled is a sparse write, not a stream.
        let file = vault.open_file_handle_with_options("sparse", true, true, true)?;
        file.write_range(0, &data[..1_500_000])?;
        file.write_range(2_000_000, &data[2_000_000..2_100_000])?;
        file.release()?;
        let mut sparse = data[..2_100_000].to_vec();
        sparse[1_500_000..2_000_000].fill(0);
        assert_eq!(vault.read_file("sparse")?, sparse);
        assert_eq!(vault.fsck(true)?.staged_reference_count, 0);
        Ok(())
    }

    #[test]
    fn late_halves_commits_and_hole_fills_stay_mostly_streamed() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        small_stream_options(&vault)?;
        let mut options = vault.write_options()?;
        options.storage.mutation_unit_size_bytes = 8 * 1024;
        vault.set_write_options(options)?;
        let data = text(12 * 1024 * 1024, 29);
        // Like the macOS NFS client: the first half of every 128 KiB block
        // goes out at once, the second half 1 MiB later, and commits
        // arrive while later halves are still missing.
        let half = 64 * 1024;
        let lag = 1024 * 1024 / (2 * half);
        let blocks = data.len() / (2 * half);
        let mut order = Vec::new();
        for block in 0..blocks + lag {
            if block < blocks {
                order.push(block * 2 * half);
            }
            if block >= lag {
                order.push((block - lag) * 2 * half + half);
            }
        }
        let file = vault.open_file_handle_with_options("nfs", true, true, true)?;
        for (index, offset) in order.iter().enumerate() {
            file.write_range(*offset as u64, &data[*offset..*offset + half])?;
            if index % 64 == 63 {
                file.fsync()?;
            }
        }
        file.release()?;
        assert_eq!(vault.read_file("nfs")?, data);
        let units = unit_lengths(&vault, "nfs")?;
        assert!(
            units.len() < data.len() / (24 * 1024),
            "{} units mostly kept the 8 KiB mutation size",
            units.len()
        );
        assert_eq!(vault.fsck(true)?.staged_reference_count, 0);
        Ok(())
    }

    #[test]
    fn short_streams_and_appends_follow_full_write_boundaries() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        small_stream_options(&vault)?;
        // A short head sealed before the type is known is still rechunked.
        let data = text(600 * 1024, 11);
        vault.write_file("put", &data)?;
        let file = vault.open_file_handle_with_options("short", true, true, true)?;
        file.write_range(0, &data[..100 * 1024])?;
        let mut own = Vec::new();
        file.read_to_writer(&mut own)?;
        assert_eq!(own, data[..100 * 1024]);
        file.append(&data[100 * 1024..])?;
        file.release()?;
        assert_eq!(vault.read_file("short")?, data);
        assert_eq!(unit_lengths(&vault, "short")?, unit_lengths(&vault, "put")?);

        // A short existing file continues as one stream from offset zero.
        vault.write_file("grown", &data[..50 * 1024])?;
        let file = vault.open_file_handle("grown")?;
        file.write_range(50 * 1024, &data[50 * 1024..])?;
        file.release()?;
        assert_eq!(vault.read_file("grown")?, data);
        assert_eq!(unit_lengths(&vault, "grown")?, unit_lengths(&vault, "put")?);

        // A longer file keeps its finalized prefix and rechunks its provisional tail with the append.
        let base = text(2 * 1024 * 1024, 13);
        let appended = text(3 * 1024 * 1024 + 99, 17);
        vault.write_file("log", &base)?;
        let mut expected = unit_lengths(&vault, "log")?;
        let previous_tail = expected.pop().ok_or(Error::Aborted)? as usize;
        let file = vault.open_file_handle("log")?;
        for part in appended.chunks(64 * 1024) {
            file.append(part)?;
        }
        file.release()?;
        let strategy = vault.write_options()?.chunking;
        expected.extend(
            strategy
                .chunk(&[&base[base.len() - previous_tail..], &appended].concat())?
                .iter()
                .map(|chunk| chunk.len() as u32),
        );
        assert_eq!(unit_lengths(&vault, "log")?, expected);
        assert_eq!(vault.read_file("log")?, [base, appended].concat());

        // Leaving the stream falls back to bounded mutation units.
        let file = vault.open_file_handle("put")?;
        file.write_range(0, &data[..300 * 1024])?;
        file.write_range(10, b"patched")?;
        file.release()?;
        let mut patched = data.clone();
        patched[10..17].copy_from_slice(b"patched");
        assert_eq!(vault.read_file("put")?, patched);
        assert_eq!(vault.fsck(true)?.staged_reference_count, 0);
        Ok(())
    }

    #[test]
    fn idle_sealing_publishes_only_when_dirty_unit_budget_reaches_half() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        vault.write_file("body", b"published")?;
        vault.flush_pending_records()?;
        let original = vault.head("body")?.version;
        let mut options = vault.write_options()?;
        options.handle_dirty_max_bytes = 2 * 1024 * 1024;
        options.handle_dirty_max_age_ms = 50;
        options.storage.mutation_unit_size_bytes = 64 * 1024;
        options.content_max_units = 2 * 65;
        vault.set_write_options(options)?;
        let file = vault.open_file_handle("body")?;
        // An in-place modification (not a stream from offset zero or EOF)
        // seals bounded mutation units, which fill the record budget.
        file.write_range(4, &vec![0x91; 4 * 1024 * 1024 - 4])?;
        assert_eq!(vault.head("body")?.version, original);
        file.write_range(4 * 1024 * 1024, &[0x91; 128 * 1024])?;
        let deadline = Instant::now() + Duration::from_secs(10);
        while vault.head("body")?.version == original {
            assert!(
                Instant::now() < deadline,
                "Dirty unit budget did not trigger publication"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(vault.file_history("body")?.len(), 2);
        let mut expected = b"publ".to_vec();
        expected.resize(4 * 1024 * 1024 + 128 * 1024, 0x91);
        assert_eq!(vault.read_file("body")?, expected);
        Ok(())
    }

    #[test]
    fn byte_limit_and_idle_deadline_seal_without_publishing() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        vault.write_file("body", b"published")?;
        vault.flush_pending_records()?;
        let version = vault.head("body")?.version;
        let mut options = vault.write_options()?;
        assert_eq!(options.handle_dirty_max_bytes, 67_108_864);
        assert_eq!(options.handle_dirty_max_age_ms, 2_000);
        options.handle_dirty_max_bytes = 65_536;
        options.handle_dirty_max_age_ms = 50;
        vault.set_write_options(options)?;
        let file = vault.open_file_handle("body")?;
        file.write_range(0, &[17; 65_536])?;
        assert_eq!(
            file.write
                .lock()
                .map_err(|_| Error::Aborted)?
                .retained_bytes,
            0
        );
        assert_eq!(vault.head("body")?.version, version);
        file.write_range(100, &[23; 4_096])?;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if file
                .write
                .lock()
                .map_err(|_| Error::Aborted)?
                .retained_bytes
                == 0
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "Idle worker did not seal the private body"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(vault.head("body")?.version, version);
        assert_eq!(vault.read_file("body")?, b"published");
        file.fsync()?;
        let mut expected = vec![17; 65_536];
        expected[100..4_196].fill(23);
        assert_eq!(vault.read_file("body")?, expected);
        assert_eq!(vault.file_history("body")?.len(), 2);
        Ok(())
    }

    #[test]
    fn sealing_discards_plaintext_and_old_generation_handles_cannot_republish() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        vault.write_file("body", b"published")?;
        let file = vault.open_file_handle("body")?;
        file.write_range(0, b"secret dirty bytes")?;
        assert_ne!(
            file.write
                .lock()
                .map_err(|_| Error::Aborted)?
                .retained_bytes,
            0
        );
        vault.seal()?;
        assert_eq!(
            file.write
                .lock()
                .map_err(|_| Error::Aborted)?
                .retained_bytes,
            0
        );
        assert!(file.flush().is_err());
        vault.unseal_with_password("password")?;
        assert!(file.write_range(0, b"revoked").is_err());
        assert_eq!(vault.read_file("body")?, b"published");
        Ok(())
    }
}
