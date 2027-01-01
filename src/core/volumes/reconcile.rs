//! Streaming immutable metadata repair when disks leave or return.
use super::*;
use std::collections::BTreeSet;
use std::io::{Seek, SeekFrom};

const RECONCILE_COPY_WORKERS: usize = 16;

/// Copy one immutable metadata object to every online disk that lacks it,
/// or holds it with a different length, and read each result back.
fn copy_metadata(
    online: &[OnlineVolume],
    name: &ObjectName,
    held: &[(usize, u64)],
) -> ObjectStoreResult<()> {
    let mut staged = tempfile::tempfile()?;
    let mut found = false;
    for volume in online {
        staged.set_len(0)?;
        staged.seek(SeekFrom::Start(0))?;
        if volume.directory.get_to_writer(name, &mut staged)? {
            found = true;
            break;
        }
        if volume.physical_path(name)?.exists() {
            return Err(ObjectStoreError::Integrity);
        }
    }
    if !found {
        return Err(ObjectStoreError::Integrity);
    }
    let length = staged.seek(SeekFrom::End(0))?;
    for (index, volume) in online.iter().enumerate() {
        if held.contains(&(index, length)) {
            continue;
        }
        staged.seek(SeekFrom::Start(0))?;
        volume.directory.put(name, &mut staged)?;
        if !volume.directory.get_to_writer(name, &mut std::io::sink())? {
            return Err(ObjectStoreError::Integrity);
        }
    }
    Ok(())
}

impl VolumeGroupStore {
    pub(super) fn reconcile_metadata(&self) -> ObjectStoreResult<()> {
        let online = self.online_volumes()?;
        if online.len() < usize::from(self.descriptor.copies) {
            return Err(ObjectStoreError::InvalidConfiguration(
                "Fewer online volumes than required copies",
            ));
        }
        if !self.provisional_topology {
            for volume in &online {
                let previous = read_volume_descriptor(&volume.config.path)
                    .map_err(|_| ObjectStoreError::Integrity)?
                    .ok_or(ObjectStoreError::Integrity)?;
                if previous.written_at_epoch_ms < self.descriptor.written_at_epoch_ms {
                    let mut current = self.descriptor.clone();
                    current.volume_id = volume.volume_id;
                    replace_volume_descriptor(&volume.config.path, &current)
                        .map_err(|_| ObjectStoreError::Integrity)?;
                }
            }
        }
        let descriptor = self.read_descriptor()?.ok_or(ObjectStoreError::Integrity)?;
        let expected = cipherfs::core::format::StoreDescriptor::parse(&descriptor)
            .map_err(|_| ObjectStoreError::Integrity)?;
        for volume in &online {
            volume.directory.create_descriptor(&descriptor)?;
            let current = volume
                .directory
                .read_descriptor()?
                .ok_or(ObjectStoreError::Integrity)?;
            if cipherfs::core::format::StoreDescriptor::parse(&current)
                .map_err(|_| ObjectStoreError::Integrity)?
                != expected
            {
                return Err(ObjectStoreError::Integrity);
            }
        }
        // Advance one bounded union page at a time, rather than retaining a
        // catalogue proportional to the number of files or historical versions.
        let mut after = None;
        loop {
            let mut names = BTreeSet::new();
            // Name -> listed sizes, one per disk holding it. A name within the
            // union's first page is within every holder's page as well.
            let mut holders = BTreeMap::<String, Vec<(usize, u64)>>::new();
            let mut more = false;
            for (index, volume) in online.iter().enumerate() {
                let page = volume.directory.list("", after.as_deref(), 128)?;
                more |= page.next_after.is_some();
                for entry in page.entries {
                    holders
                        .entry(entry.name.clone())
                        .or_default()
                        .push((index, entry.size_bytes));
                    names.insert(entry.name);
                }
            }
            more |= names.len() > 128;
            let names: Vec<_> = names.into_iter().take(128).collect();
            let mut pending = Vec::new();
            for text in &names {
                // Match ordinary directory readers: unrecognized names are
                // not current objects and must remain untouched.
                let Some(name) = crate::sync::engine::supported_object_name(text) else {
                    continue;
                };
                if matches!(name, ObjectName::Pack { .. }) || is_checkpoint_object(&name) {
                    continue;
                }
                let held = &holders[text];
                // Immutable and already on every disk with one length: nothing
                // to copy. Content checks belong to an explicit repair.
                if held.len() == online.len() && held.iter().all(|(_, size)| *size == held[0].1) {
                    continue;
                }
                pending.push((name, held.clone()));
            }
            // Each copy still fsyncs and is read back before this page ends;
            // concurrent copies share journal commits and disk queue depth.
            let workers = pending.len().clamp(1, RECONCILE_COPY_WORKERS);
            let chunk = pending.len().div_ceil(workers).max(1);
            std::thread::scope(|scope| {
                let handles: Vec<_> = pending
                    .chunks(chunk)
                    .map(|part| {
                        let online = &online;
                        scope.spawn(move || {
                            part.iter()
                                .try_for_each(|(name, held)| copy_metadata(online, name, held))
                        })
                    })
                    .collect();
                handles.into_iter().try_for_each(|handle| {
                    handle
                        .join()
                        .map_err(|_| ObjectStoreError::Transport("Metadata copy worker failed"))?
                })
            })?;
            if !more {
                break;
            }
            let Some(last) = names.last() else {
                return Err(ObjectStoreError::Integrity);
            };
            after = Some(last.clone());
        }
        Ok(())
    }
}
