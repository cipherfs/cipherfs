//! Find the exact enrollment checkpoint in a configured store.
use crate::sync::archive_store::{fetch, visit_suffix};
use crate::sync::object_store::{ObjectStore, ObjectStoreError};
use cipherfs::core::index::{checkpoint_manifest::IndexSizeSummary, segment};
use cipherfs::core::vault::{EnrollmentArchiveCarrier, EnrollmentBundle, PendingDevice};
use cipherfs::core::{Error, LogicalArtifactLimits, ObjectName, Result};
use std::collections::BTreeMap;

const PAGE_SIZE: usize = 256;

fn transport(error: ObjectStoreError) -> Error {
    Error::Other(error.to_string())
}

pub(super) fn matches_store(
    store: &dyn ObjectStore,
    vault_id: cipherfs::core::index::VaultId,
    identity: ObjectName,
) -> Result<bool> {
    let Some(bytes) = store.read_descriptor().map_err(transport)? else {
        return Ok(false);
    };
    let descriptor = cipherfs::core::format::StoreDescriptor::parse(&bytes)?;
    if descriptor.vault_id != vault_id {
        return Ok(false);
    }
    let page = store.list("s/", None, PAGE_SIZE).map_err(transport)?;
    let mut names = page
        .entries
        .iter()
        .filter_map(|entry| ObjectName::parse(&entry.name));
    if page.next_after.is_some() || names.next() != Some(identity) || names.next().is_some() {
        return Ok(false);
    }
    Ok(true)
}

pub(super) struct EnrollmentCheckpoint {
    pub(super) name: ObjectName,
    pub(super) summary: IndexSizeSummary,
    pub(super) carriers: Vec<Vec<u8>>,
}

pub(super) fn discover(
    store: &dyn ObjectStore,
    pending: &PendingDevice,
    bundle: &EnrollmentBundle,
    limits: LogicalArtifactLimits,
) -> Result<Option<EnrollmentCheckpoint>> {
    let mut after = None;
    loop {
        let page = store
            .list("c/", after.as_deref(), PAGE_SIZE)
            .map_err(transport)?;
        for entry in page.entries {
            let Some(name @ ObjectName::Checkpoint { .. }) = ObjectName::parse(&entry.name) else {
                continue;
            };
            let Some(bytes) = fetch(store, &name)? else {
                continue;
            };
            let manifest = match pending.inspect_enrollment_checkpoint(bundle, limits, name, &bytes)
            {
                Ok(Some(manifest)) if !manifest.authority_archive_pages.is_empty() => manifest,
                Ok(_) | Err(Error::Corrupted(_) | Error::Unsupported(_)) => continue,
                Err(error) => return Err(error),
            };
            let classify = pending.enrollment_archive_carrier_filter(
                bundle,
                limits,
                name,
                manifest.base_anchor,
            )?;
            let mut carriers = BTreeMap::new();
            let mut total = 0usize;
            let mut candidate = false;
            visit_suffix(store, &manifest.frontier, &mut |bytes| {
                let kind = match classify(bytes) {
                    Ok(Some(kind)) => kind,
                    // The suffix can contain an ordinary version whose pages
                    // are in the checkpoint we have yet to select. It cannot
                    // serve as a decoded carrier until those pages are held.
                    Ok(None)
                    | Err(Error::Corrupted(_) | Error::Unsupported(_) | Error::NotFound(_)) => {
                        return Ok(());
                    }
                    Err(error) => return Err(error),
                };
                let hash = segment::segment_hash(bytes);
                if carriers.contains_key(&hash) {
                    return Ok(());
                }
                total = total.saturating_add(bytes.len());
                if total > limits.max_wire_size_bytes()
                    || carriers.len() >= limits.max_entries_count()
                {
                    return Err(Error::BudgetExceeded(
                        "Enrollment suffix proof exceeds local limits".into(),
                    ));
                }
                candidate |= kind == EnrollmentArchiveCarrier::Candidate;
                carriers.insert(hash, bytes.to_vec());
                Ok(())
            })?;
            if candidate {
                return Ok(Some(EnrollmentCheckpoint {
                    name,
                    summary: manifest.index_size_summary,
                    carriers: carriers.into_values().collect(),
                }));
            }
        }
        let Some(next) = page.next_after else {
            return Ok(None);
        };
        if after.as_ref().is_some_and(|previous| *previous >= next) {
            return Err(Error::Corrupted(
                "Enrollment checkpoint listing cursor did not advance".into(),
            ));
        }
        after = Some(next);
    }
}
