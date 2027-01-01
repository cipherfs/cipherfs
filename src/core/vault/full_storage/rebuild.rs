use super::*;
use crate::core::ImportOutcome;
use crate::sync::{DirectoryObjectStore, Fetch, ObjectStore, ObjectStoreLimits};

impl Vault {
    /// Build a new device from authenticated originals on surviving Full volumes.
    pub fn rebuild_from_full_storage(
        path: &Path,
        password: &str,
        name: String,
        init_info: &InitInfo,
        recovery: &crate::core::RecoveryKey,
        directories: &[PathBuf],
        limits: crate::core::LogicalArtifactLimits,
    ) -> Result<Self> {
        let mut paths = Vec::with_capacity(directories.len());
        for directory in directories {
            paths.push(directory.canonicalize()?);
        }
        let mut descriptors = paths
            .iter()
            .map(|path| Volume::read_descriptor(path)?.ok_or(Error::ContentUnavailable));
        let first = descriptors.next().ok_or(Error::ContentUnavailable)??;
        let location = StoreLocation::Volumes {
            volumes: paths.iter().cloned().map(VolumeConfig::new).collect(),
            copies: first.copies,
        };
        location.validate_volumes()?;
        if first.vault_id != init_info.trust_anchor.vault_id {
            return Err(Error::InvalidConfig(
                "Full storage belongs to another vault".into(),
            ));
        }
        for descriptor in descriptors {
            let descriptor = descriptor?;
            if descriptor.store_id != first.store_id
                || descriptor.vault_id != first.vault_id
                || descriptor.copies != first.copies
                || descriptor.volumes != first.volumes
                || descriptor.written_at_epoch_ms != first.written_at_epoch_ms
            {
                return Err(Error::InvalidConfig("Full storage topology differs".into()));
            }
        }
        let config = StoreConfig::new(first.store_id, location);
        let group = FullStorage::open(first.vault_id, &config)?;
        if group.volumes.len() != paths.len() {
            return Err(Error::InvalidConfig(
                "A supplied Full storage volume is detached".into(),
            ));
        }
        let mut envelopes = BTreeMap::new();
        let mut originals = BTreeMap::new();
        let mut seen_containers = HashSet::new();
        for path in paths {
            let store = DirectoryObjectStore::open(&path, ObjectStoreLimits::default())
                .map_err(|error| Error::InvalidConfig(error.to_string()))?;
            for prefix in ["r/", "i/"] {
                let mut cursor = None;
                loop {
                    let page = store
                        .list(prefix, cursor.as_deref(), 256)
                        .map_err(|error| Error::InvalidConfig(error.to_string()))?;
                    for entry in page.entries {
                        let object = ObjectName::parse_checked(&entry.name)?;
                        if !seen_containers.insert(object) {
                            continue;
                        }
                        let bytes = match store
                            .get(&object)
                            .map_err(|error| Error::InvalidConfig(error.to_string()))?
                        {
                            Fetch::Found(bytes) if object.matches_payload(&bytes) => bytes,
                            _ => return Err(Error::ContentUnavailable),
                        };
                        if prefix == "r/" {
                            envelopes.insert(object, bytes);
                        } else {
                            for candidate in crate::core::index::container::decode_sealed(&bytes)? {
                                let original =
                                    &bytes[candidate.offset..candidate.offset + candidate.len];
                                let key = (candidate.seq, candidate.device);
                                if let Some(previous) = originals.insert(key, original.to_vec())
                                    && previous.as_slice() != original
                                {
                                    return Err(Error::Corrupted(
                                        "Conflicting signed originals".into(),
                                    ));
                                }
                            }
                        }
                    }
                    cursor = page.next_after;
                    if cursor.is_none() {
                        break;
                    }
                }
            }
        }
        let mut init_info = init_info.clone();
        init_info.stores.clear();
        let envelopes: Vec<_> = envelopes.into_iter().collect();
        let all: Vec<_> = originals.into_values().collect();
        let vault = crate::core::vault::VerifiedRecoveryLog::read(
            &init_info,
            recovery,
            &envelopes,
            limits,
            |visit| {
                for bytes in &all {
                    visit(bytes)?;
                }
                Ok(())
            },
        )?
        .complete(path, password, name, &init_info, recovery, limits, false)?;
        let mut pending: Vec<&Vec<u8>> = all.iter().collect();
        while !pending.is_empty() {
            let before = pending.len();
            let mut deferred = Vec::new();
            for bytes in pending {
                // A version whose page an anchor compacted away resolves
                // through the page its author re-sent in a later original.
                match vault.import_segment_from_set(bytes, &all)? {
                    ImportOutcome::Imported | ImportOutcome::Duplicate | ImportOutcome::Ignored => {
                    }
                    ImportOutcome::Deferred { .. } => deferred.push(bytes),
                    ImportOutcome::Rejected(reason) => return Err(Error::Corrupted(reason)),
                    ImportOutcome::Held => return Err(Error::ContentUnavailable),
                }
            }
            if deferred.len() == before {
                return Err(Error::ContentUnavailable);
            }
            pending = deferred;
        }
        vault.require_enrollment_anchor()?;
        {
            let mut inner = vault.lock_inner()?;
            let StoreLocation::Volumes { volumes, .. } = &config.location else {
                return Err(Error::Aborted);
            };
            for volume in volumes {
                validate_dedicated_volume(&inner, &volume.path)?;
            }
            let tx = inner.db.write()?;
            save_configuration(&tx, &config)?;
            tx.commit()?;
            inner.full_storage_configured = true;
        }
        vault.set_role(crate::core::Role::Full)?;
        Ok(vault)
    }
}
