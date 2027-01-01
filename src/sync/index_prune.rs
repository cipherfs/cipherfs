//! Removing index containers that a wider container of the same author covers.
//!
//! Synchronization uploads small index containers promptly, merges them into
//! wider ones later and never deletes, so the covered small containers stay in
//! the store as duplicates. This cleanup removes them. It runs separately from
//! synchronization, with credentials that may delete, and deletes a container
//! only after reading both it and the covering container and finding every
//! segment of the small one, byte for byte, in the wider one.
use crate::sync::object_store::{
    Fetch, ObjectName, ObjectStore, ObjectStoreError, ObjectStoreResult,
};
use cipherfs::core::index::DeviceId;
use cipherfs::core::index::container;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Index object prefix.
const INDEX_PREFIX: &str = "i/";
/// Listing page size.
const PAGE_SIZE: usize = 1000;

/// What one cleanup pass found and did.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexPruneReport {
    /// Whether covered containers were deleted, or only reported.
    pub applied: bool,
    /// Sealed index containers listed in the store.
    pub containers_count: u64,
    /// Containers verified to be duplicated by a wider container.
    pub covered_count: u64,
    /// Bytes of the verified duplicates.
    pub covered_size_bytes: u64,
    /// Verified duplicates deleted in this pass.
    pub deleted_count: u64,
    /// Containers covered by name whose bytes could not be verified; kept.
    pub unverified_count: u64,
}

/// Bounds of a listed container.
#[derive(Clone, Copy)]
struct Listed {
    name: ObjectName,
    first: u64,
    last: u64,
    len: u64,
}

/// Find covered index containers and, with `apply`, delete them. Without
/// `apply` nothing in the store changes.
pub fn prune_index_containers(
    store: &dyn ObjectStore,
    apply: bool,
) -> ObjectStoreResult<IndexPruneReport> {
    let mut report = IndexPruneReport {
        applied: apply,
        ..IndexPruneReport::default()
    };
    let mut by_author: BTreeMap<DeviceId, Vec<Listed>> = BTreeMap::new();
    let mut after: Option<String> = None;
    loop {
        let page = store.list(INDEX_PREFIX, after.as_deref(), PAGE_SIZE)?;
        for entry in &page.entries {
            let Ok(
                name @ ObjectName::SegmentContainer {
                    device,
                    first,
                    last,
                    len,
                    ..
                },
            ) = ObjectName::parse_checked(&entry.name)
            else {
                continue;
            };
            report.containers_count += 1;
            by_author.entry(device).or_default().push(Listed {
                name,
                first,
                last,
                len,
            });
        }
        match page.next_after {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    for listed in by_author.values() {
        let mut wider_cache: Option<(ObjectName, Vec<u8>, Vec<container::Entry>)> = None;
        for small in listed {
            let Some(wider) = listed
                .iter()
                .filter(|wider| {
                    wider.first <= small.first
                        && wider.last >= small.last
                        && wider.last - wider.first > small.last - small.first
                })
                .max_by_key(|wider| wider.last - wider.first)
            else {
                continue;
            };
            if !verified_duplicate(store, small, wider, &mut wider_cache)? {
                report.unverified_count += 1;
                continue;
            }
            report.covered_count += 1;
            report.covered_size_bytes += small.len;
            if apply {
                match store.delete(&small.name) {
                    Ok(()) => {}
                    Err(ObjectStoreError::Io(error))
                        if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
                report.deleted_count += 1;
            }
        }
    }
    Ok(report)
}

/// Whether every segment of `small` appears with identical bytes in `wider`,
/// both read from the store and decoded as sealed containers.
fn verified_duplicate(
    store: &dyn ObjectStore,
    small: &Listed,
    wider: &Listed,
    cache: &mut Option<(ObjectName, Vec<u8>, Vec<container::Entry>)>,
) -> ObjectStoreResult<bool> {
    if cache
        .as_ref()
        .is_none_or(|(name, _, _)| *name != wider.name)
    {
        *cache = None;
        let Fetch::Found(bytes) = store.get(&wider.name)? else {
            return Ok(false);
        };
        let Ok(entries) = container::decode_sealed(&bytes) else {
            return Ok(false);
        };
        *cache = Some((wider.name, bytes, entries));
    }
    let Some((_, wider_bytes, wider_entries)) = cache.as_ref() else {
        return Ok(false);
    };
    let Fetch::Found(small_bytes) = store.get(&small.name)? else {
        return Ok(false);
    };
    let Ok(small_entries) = container::decode_sealed(&small_bytes) else {
        return Ok(false);
    };
    for entry in &small_entries {
        let Some(index) = entry.seq.checked_sub(wider.first) else {
            return Ok(false);
        };
        let Some(matching) = usize::try_from(index)
            .ok()
            .and_then(|index| wider_entries.get(index))
        else {
            return Ok(false);
        };
        if matching.seq != entry.seq
            || matching.device != entry.device
            || wider_bytes[matching.offset..matching.offset + matching.len]
                != small_bytes[entry.offset..entry.offset + entry.len]
        {
            return Ok(false);
        }
    }
    Ok(!small_entries.is_empty())
}
