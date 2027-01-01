//! Read exact checkpoint objects and original signed suffixes from a store.
use super::object_store::{Fetch, ObjectStore, ObjectStoreError};
use crate::core::index::{SegmentRef, container, segment};
use crate::core::{Error, ObjectName, Result};
use std::collections::BTreeMap;

const PAGE_SIZE: usize = 256;

fn transport(error: ObjectStoreError) -> Error {
    if super::stores::recovery_store_unavailable(&error) {
        tracing::warn!(%error, "Recovery store read unavailable");
        Error::ContentUnavailable
    } else {
        Error::Other(error.to_string())
    }
}

pub(super) fn fetch(store: &dyn ObjectStore, name: &ObjectName) -> Result<Option<Vec<u8>>> {
    match store.get(name).map_err(transport)? {
        Fetch::Found(bytes) if name.matches_payload(&bytes) => Ok(Some(bytes)),
        Fetch::Found(_) => Err(Error::Corrupted(
            "Archive store object differs from its name".into(),
        )),
        Fetch::NotArrived => Ok(None),
    }
}

pub(crate) fn visit_suffix(
    store: &dyn ObjectStore,
    frontier: &[SegmentRef],
    visit: &mut (impl FnMut(&[u8]) -> Result<()> + ?Sized),
) -> Result<()> {
    let through: BTreeMap<_, _> = frontier.iter().map(|tip| (tip.device, tip.seq)).collect();
    let mut after = None;
    loop {
        let page = store
            .list("i/", after.as_deref(), PAGE_SIZE)
            .map_err(transport)?;
        for entry in page.entries {
            match ObjectName::parse(&entry.name) {
                Some(name @ ObjectName::Segment { device, seq, .. })
                    if seq > through.get(&device).copied().unwrap_or(0) =>
                {
                    if let Some(bytes) = fetch(store, &name)? {
                        let header = segment::verify_signature(&bytes)?;
                        if header.device != device || header.seq != seq {
                            return Err(Error::Corrupted(
                                "Archive segment position differs from its store name".into(),
                            ));
                        }
                        visit(&bytes)?;
                    }
                }
                Some(
                    name @ ObjectName::SegmentContainer {
                        device,
                        first,
                        last,
                        ..
                    },
                ) if last > through.get(&device).copied().unwrap_or(0) => {
                    if let Some(bytes) = fetch(store, &name)? {
                        let entries = container::decode_sealed(&bytes)?;
                        if entries.first().map(|entry| (entry.device, entry.seq))
                            != Some((device, first))
                            || entries.last().map(|entry| (entry.device, entry.seq))
                                != Some((device, last))
                        {
                            return Err(Error::Corrupted(
                                "Archive container bounds differ from its store name".into(),
                            ));
                        }
                        for entry in entries {
                            if entry.seq > through.get(&entry.device).copied().unwrap_or(0) {
                                visit(&bytes[entry.offset..entry.offset + entry.len])?;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        let Some(next) = page.next_after else { break };
        if after.as_ref().is_some_and(|previous| *previous >= next) {
            return Err(Error::Corrupted(
                "Archive index listing cursor did not advance".into(),
            ));
        }
        after = Some(next);
    }
    for tail in store.list_index_tails().map_err(transport)? {
        let Fetch::Found(bytes) = store.read_index_tail(&tail).map_err(transport)? else {
            continue;
        };
        let scan = container::scan(&bytes)?;
        if let Some(first) = scan.entries.first()
            && (first.device, first.seq) != (tail.device, tail.first_seq)
        {
            return Err(Error::Corrupted(
                "Archive open tail does not start at its store position".into(),
            ));
        }
        for entry in &scan.entries {
            if entry.device == tail.device
                && entry.seq > through.get(&entry.device).copied().unwrap_or(0)
            {
                visit(scan.segment(&bytes, entry))?;
            }
        }
    }
    Ok(())
}

pub(super) fn visit_reachable_suffix(
    stores: &[std::sync::Arc<dyn ObjectStore>],
    frontier: &[SegmentRef],
    visit: &mut dyn FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    for store in stores {
        match visit_suffix(store.as_ref(), frontier, visit) {
            Ok(()) => {}
            Err(Error::ContentUnavailable) => {
                tracing::warn!("Recovery store suffix unavailable");
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

pub(super) fn has_epoch_opening(store: &dyn ObjectStore, opening: SegmentRef) -> Result<bool> {
    let before_opening = SegmentRef {
        seq: opening.seq.saturating_sub(1),
        ..opening
    };
    let mut found = false;
    match visit_suffix(store, &[before_opening], &mut |bytes| {
        found |= segment::segment_hash(bytes) == opening.hash;
        Ok(())
    }) {
        Ok(()) => Ok(found),
        Err(Error::ContentUnavailable) => Ok(false),
        Err(error) => Err(error),
    }
}

pub(super) struct RecoveryArchive {
    pub(super) authority: crate::core::vault::VerifiedRecoveryArchive,
    pub(super) store_index: usize,
    pub(super) manifest: Vec<u8>,
    pub(super) carriers: Vec<Vec<u8>>,
}

pub(super) fn discover_recovery(
    stores: &[std::sync::Arc<dyn ObjectStore>],
    init: &crate::core::vault::InitInfo,
    recovery: &crate::core::RecoveryKey,
    envelopes: &[(ObjectName, Vec<u8>)],
    limits: crate::core::LogicalArtifactLimits,
    selected: Option<[u8; 32]>,
    mut has_opening: impl FnMut(ObjectName, SegmentRef, Option<usize>) -> Result<bool>,
) -> Result<(Option<RecoveryArchive>, bool)> {
    use crate::core::Vault;

    let mut heads = BTreeMap::<[u8; 32], RecoveryArchive>::new();
    let mut paths = BTreeMap::<[u8; 32], crate::core::vault::RecoveryPath>::new();
    let mut superseded_recovery_key = false;
    'stores: for (index, store) in stores.iter().enumerate() {
        let mut after = None;
        loop {
            let page = match store
                .list("c/", after.as_deref(), PAGE_SIZE)
                .map_err(transport)
            {
                Ok(page) => page,
                Err(Error::ContentUnavailable) => continue 'stores,
                Err(error) => return Err(error),
            };
            for entry in page.entries {
                let Some(name @ ObjectName::Checkpoint { .. }) = ObjectName::parse(&entry.name)
                else {
                    continue;
                };
                let wire = match fetch(store.as_ref(), &name) {
                    Ok(Some(wire)) => wire,
                    Ok(None) => continue,
                    Err(Error::ContentUnavailable) => continue 'stores,
                    Err(error) => return Err(error),
                };
                for (envelope, bytes) in envelopes {
                    let (manifest, classify) = match Vault::inspect_recovery_checkpoint(
                        init,
                        recovery,
                        (*envelope, bytes),
                        (name, &wire),
                        limits,
                    ) {
                        Ok(Some((manifest, classify)))
                            if !manifest.authority_archive_pages.is_empty() =>
                        {
                            (manifest, classify)
                        }
                        Ok(_)
                        | Err(
                            Error::InvalidPassword | Error::Corrupted(_) | Error::Unsupported(_),
                        ) => continue,
                        Err(error) => return Err(error),
                    };
                    let mut carriers = BTreeMap::new();
                    let mut total = 0usize;
                    let mut votes = std::collections::BTreeSet::new();
                    let suffix = visit_suffix(store.as_ref(), &manifest.frontier, &mut |bytes| {
                        match classify(bytes, &mut votes) {
                            Ok(true) => {}
                            Ok(false)
                            | Err(
                                Error::Corrupted(_) | Error::Unsupported(_) | Error::NotFound(_),
                            ) => {
                                return Ok(());
                            }
                            Err(error) => return Err(error),
                        }
                        let hash = segment::segment_hash(bytes);
                        if carriers.contains_key(&hash) {
                            return Ok(());
                        }
                        total = total.saturating_add(bytes.len());
                        if total > limits.max_wire_size_bytes()
                            || carriers.len() >= limits.max_entries_count()
                        {
                            return Err(Error::BudgetExceeded(
                                "Recovery suffix proof exceeds local limits".into(),
                            ));
                        }
                        carriers.insert(hash, bytes.to_vec());
                        Ok(())
                    });
                    match suffix {
                        Ok(()) => {}
                        Err(Error::ContentUnavailable) => continue 'stores,
                        Err(error) => return Err(error),
                    }
                    let carriers: Vec<_> = carriers.into_values().collect();
                    let verified = match Vault::verify_recovery_archive(
                        init,
                        recovery,
                        (*envelope, bytes),
                        (name, &wire),
                        &carriers,
                        limits,
                        &mut |object| fetch(store.as_ref(), object),
                        &mut |id, mut path| {
                            path.record_votes(&votes);
                            if !paths.values().any(|existing| existing.includes(id)) {
                                paths.retain(|ancestor, _| !path.includes(*ancestor));
                                paths.insert(id, path);
                            }
                        },
                        &mut |visit| visit_reachable_suffix(stores, &manifest.frontier, visit),
                    ) {
                        Ok(Some(verified)) => verified,
                        Ok(None) => {
                            superseded_recovery_key = true;
                            continue;
                        }
                        Err(
                            Error::InvalidPassword
                            | Error::NotFound(_)
                            | Error::ContentUnavailable
                            | Error::PermissionDenied(_)
                            | Error::Corrupted(_),
                        ) => continue,
                        Err(error) => return Err(error),
                    };
                    let opening = verified.epoch_opening()?;
                    let archived_at = manifest
                        .frontier
                        .iter()
                        .any(|tip| tip.device == opening.device && tip.seq >= opening.seq)
                        .then_some(index);
                    if !has_opening(*envelope, opening, archived_at)? {
                        tracing::warn!(%envelope, "Recovery envelope epoch has not reached its store");
                        continue;
                    }
                    let id = verified.rank.1;
                    if !paths.contains_key(&id)
                        || heads.get(&id).is_some_and(|head| {
                            head.authority.epoch_generation >= verified.epoch_generation
                        })
                    {
                        continue;
                    }
                    heads.retain(|id, _| paths.contains_key(id));
                    heads.insert(
                        id,
                        RecoveryArchive {
                            authority: verified,
                            store_index: index,
                            manifest: wire.clone(),
                            carriers,
                        },
                    );
                }
            }
            let Some(next) = page.next_after else { break };
            if after.as_ref().is_some_and(|previous| *previous >= next) {
                return Err(Error::Corrupted(
                    "Recovery checkpoint listing did not advance".into(),
                ));
            }
            after = Some(next);
        }
    }
    let chosen = crate::core::vault::RecoveryPath::choose(paths.values(), selected)?;
    let best = chosen.and_then(|id| heads.remove(&id));
    if best.is_none() && (selected.is_some() || paths.len() > 1) {
        return Err(Error::Locked(
            "Selected recovery branch lacks verified enrollment authority".into(),
        ));
    }
    Ok((best, superseded_recovery_key))
}
