//! Shared management policy and scheduled epoch rotation.

use super::*;
use crate::core::{VaultPolicy, index::SegmentRef};

pub(super) const RETURN_ANCESTRY_PREFIX: &[u8] = b"return-abandoned-parents/v1/";

const VERIFIED_DORMANT_HEAD_KEY: &[u8] = b"return-verified-dormant-head/v1";
const VERIFIED_DORMANT_PROOF_KEY: &[u8] = b"return-verified-dormant-proof/v1";

pub(super) fn has_verified_dormant_replacement(tx: &impl TxRead) -> Result<bool> {
    let Some(stored) = tx.get_sealed::<Vec<u8>>(Table::Settings, VERIFIED_DORMANT_HEAD_KEY)? else {
        return Ok(false);
    };
    let hash: [u8; 32] = crate::core::helpers::try_bytes_into(&stored)?;
    Ok(
        crate::core::storage::anchor_archive::head_header(tx)?
            .is_some_and(|head| head.hash == hash),
    )
}

pub(super) fn remember_verified_dormant_replacement(
    inner: &VaultInner,
    proof: &crate::core::index::finality::format_anchor::FormatAnchor,
) -> Result<()> {
    let read = inner.db.read()?;
    if has_verified_dormant_replacement(&read)? {
        return Ok(());
    }
    let head = crate::core::storage::anchor_archive::head_header(&read)?
        .ok_or_else(|| Error::Corrupted("Dormant replacement has no admitted head".into()))?;
    drop(read);
    let tx = inner.db.write()?;
    tx.put_sealed(
        Table::Settings,
        VERIFIED_DORMANT_HEAD_KEY,
        &head.hash.to_vec(),
    )?;
    tx.put_sealed(
        Table::Settings,
        VERIFIED_DORMANT_PROOF_KEY,
        &proof.canonical_bytes()?,
    )?;
    tx.commit()
}

/// Preserve pending and signed own originals before replacing the native view.
pub(super) fn stage_return_journal(
    inner: &VaultInner,
    tx: &WriteTx<'_>,
    closed: SegmentRef,
    replacement: Option<[u8; 32]>,
) -> Result<()> {
    let own = inner.device_id;
    if closed.device != own {
        return Err(Error::Corrupted(
            "Return closure belongs to another device".into(),
        ));
    }
    let frontier = tx
        .frontier(&own)?
        .ok_or_else(|| Error::Corrupted("Own source frontier is missing".into()))?;
    if closed.seq == 0
        || closed.seq > frontier.applied_seq
        || tx.segment_hash(&own, closed.seq)? != Some(closed.hash)
    {
        return Err(Error::Corrupted(
            "Return closure differs from the local accepted chain".into(),
        ));
    }
    let marker = if tx.table_exists(Table::ReturnJournal)? {
        tx.get_sealed::<crate::core::wire::metadata_generated::LocalReturnJournalEntry>(
            Table::ReturnJournal,
            &[],
        )?
    } else {
        None
    };
    if marker.as_ref().is_none_or(|row| row.phase == 4) {
        tx.put_sealed(
            Table::ReturnJournal,
            &[],
            &crate::core::wire::metadata_generated::LocalReturnJournalEntry {
                phase: 1,
                original_record: replacement.map_or_else(Vec::new, |hash| hash.to_vec()),
                ..Default::default()
            },
        )?;
    } else if marker.is_some_and(|value| value.phase == 0) {
        return Err(Error::Corrupted("Return journal phase is invalid".into()));
    }
    for seq in closed.seq..frontier.applied_seq {
        let seq = seq
            .checked_add(1)
            .ok_or_else(|| Error::Corrupted("Return source sequence overflow".into()))?;
        let key = crate::core::storage::metadata_store::segment_key(&own, seq);
        let wire = tx
            .get_plain::<Vec<u8>>(Table::Segments, &key)?
            .ok_or_else(|| Error::Corrupted("Return source is missing".into()))?;
        let header = segment::verify_signature(&wire)?;
        let index_key = inner
            .index_keys
            .get(&header.epoch)
            .ok_or_else(|| Error::Corrupted("Return source key is missing".into()))?;
        let source = inner.decode_index_segment(&wire, index_key)?;
        if source.device != own || source.seq != seq {
            return Err(Error::Corrupted("Return source position differs".into()));
        }
        for ordinal in 0..source.records.len() {
            let commit = source.record_commit(ordinal)?;
            let row = crate::core::wire::metadata_generated::LocalReturnJournalEntry {
                original_record: source.record_body(ordinal)?.body().to_vec(),
                committed_epoch_ms: commit.commit_time_ms,
                replayed_version: Vec::new(),
                phase: 0,
                expired: false,
                displaced_version: Vec::new(),
            };
            let key = [
                seq.to_be_bytes().as_slice(),
                (ordinal as u32).to_be_bytes().as_slice(),
            ]
            .concat();
            if tx.table_exists(Table::ReturnJournal)? {
                if let Some(existing) =
                    tx.get_sealed::<crate::core::wire::metadata_generated::LocalReturnJournalEntry>(
                        Table::ReturnJournal,
                        &key,
                    )?
                {
                    if existing != row {
                        return Err(Error::Corrupted("Return journal source differs".into()));
                    }
                    continue;
                }
            }
            tx.put_sealed(Table::ReturnJournal, &key, &row)?;
        }
    }
    let pending = crate::core::storage::pending::load(tx, own)?;
    for (ordinal, (body, commit)) in pending.bodies.iter().zip(&pending.commits).enumerate() {
        let key = [
            pending.state.planned_sequence.to_be_bytes().as_slice(),
            (ordinal as u32).to_be_bytes().as_slice(),
        ]
        .concat();
        let row = crate::core::wire::metadata_generated::LocalReturnJournalEntry {
            original_record: body.body().to_vec(),
            committed_epoch_ms: commit.commit_time_ms,
            replayed_version: Vec::new(),
            phase: 0,
            expired: false,
            displaced_version: Vec::new(),
        };
        if tx.table_exists(Table::ReturnJournal)? {
            if let Some(existing) = tx
                .get_sealed::<crate::core::wire::metadata_generated::LocalReturnJournalEntry>(
                Table::ReturnJournal,
                &key,
            )? {
                if existing != row {
                    return Err(Error::Corrupted(
                        "Return journal pending source differs".into(),
                    ));
                }
                continue;
            }
        }
        tx.put_sealed(Table::ReturnJournal, &key, &row)?;
    }
    Ok(())
}

/// A verified archive has already rebuilt the view. Retire only the old
/// signed suffix and retain the parent relationships needed by journal replay.
pub(super) fn finish_archived_return_rebuild(
    inner: &VaultInner,
    tx: &WriteTx<'_>,
    closed: SegmentRef,
    identity: [u8; 32],
) -> Result<()> {
    use crate::core::wire::metadata_generated::LocalReturnJournalEntry;
    let mut marker = tx
        .get_sealed::<LocalReturnJournalEntry>(Table::ReturnJournal, &[])?
        .filter(|marker| marker.phase == 1 && marker.original_record == identity)
        .ok_or_else(|| Error::Corrupted("Archived return journal differs".into()))?;
    let own = inner.device_id;
    let frontier = tx
        .frontier(&own)?
        .ok_or_else(|| Error::Corrupted("Archived return frontier is missing".into()))?;
    if own != closed.device
        || frontier.seq != closed.seq
        || frontier.applied_seq != closed.seq
        || frontier.hash != closed.hash
    {
        return Err(Error::Corrupted(
            "Archived return frontier differs from closure".into(),
        ));
    }
    let end = crate::core::helpers::prefix_end(&own.0);
    for (key, _) in tx.range_raw(
        Table::CheckpointMergedOriginals,
        &own.0,
        Some(&end),
        usize::MAX,
    )? {
        let original = crate::core::storage::checkpoint_merge::in_writer(tx, &key)?;
        if original.source.seq <= closed.seq {
            continue;
        }
        if original.eligible {
            return Err(Error::Corrupted(
                "Archived return kept an abandoned original active".into(),
            ));
        }
        if let IndexRecord::Version(version) = original.record(
            tx.crypto().version_file(),
            &crate::core::storage::manifest_pages::TxPages(tx),
        )? {
            let key = [RETURN_ANCESTRY_PREFIX, &version.id.0].concat();
            let parents: Vec<_> = version.parents.iter().flat_map(|parent| parent.0).collect();
            tx.put_sealed(Table::Settings, &key, &parents)?;
        }
        crate::core::storage::unpublished::detach_pool_reference(tx, &key)?;
        crate::core::storage::entry_store::detach_history_pool_reference(tx, &key)?;
        crate::core::storage::checkpoint_contributions::detach_pool_body(tx, &key)?;
        tx.remove_raw(Table::CheckpointMergedOriginals, &key)?;
    }
    super::devices::truncate_abandoned_source_rows(tx, &own, closed.seq, &inner.index_keys)?;
    let pending = crate::core::storage::pending::state(tx)?;
    crate::core::storage::pending::clear(tx, &pending)?;
    // Pages the abandoned suffix or the dropped tail carried travel again.
    crate::core::storage::manifest_pages::mark_compacted_except(
        tx,
        &std::collections::HashSet::new(),
    )?;
    marker.phase = 2;
    tx.put_sealed(Table::ReturnJournal, &[], &marker)
}

impl Vault {
    /// Begin the durable return of this device after an admitted dormancy.
    pub fn publish_member_active(&self) -> Result<crate::core::index::SegmentRef> {
        let own = self.device_id()?;
        // A returning device fences the open candidates of the log in its rebuild.
        self.begin_open_candidate_handoff()?;
        let mut active = None;
        let mut finished = false;
        {
            let inner = self.lock_inner()?;
            let tx = inner.db.read()?;
            let marker = if tx.table_exists(Table::ReturnJournal)? {
                tx.get_sealed::<crate::core::wire::metadata_generated::LocalReturnJournalEntry>(
                    Table::ReturnJournal,
                    &[],
                )?
            } else {
                None
            };
            // A finished return whose anchor has not yet admitted it leaves the
            // device dormant: the return already published right after the
            // closure stands, and a second one would collide with it.
            let dormant = inner.own_closed_dormant(&tx)?;
            if let Some(marker) = marker.filter(|row| row.phase == 3 || row.phase == 4) {
                let closed = crate::core::storage::anchor_archive::closed_position(&tx, own)?
                    .ok_or_else(|| Error::Corrupted("Return closure is missing".into()))?;
                let seq = closed
                    .seq
                    .checked_add(1)
                    .ok_or_else(|| Error::Corrupted("Return sequence overflow".into()))?;
                let key = crate::core::storage::metadata_store::segment_key(&own, seq);
                let pending_return = marker.phase == 4 && dormant;
                match tx.get_plain::<Vec<u8>>(Table::Segments, &key)? {
                    None if pending_return => {}
                    None => return Err(Error::Corrupted("Return segment is missing".into())),
                    Some(wire) => {
                        let header = segment::verify_signature(&wire)?;
                        let index_key = inner
                            .index_keys
                            .get(&header.epoch)
                            .ok_or_else(|| Error::Corrupted("Return key is missing".into()))?;
                        let source = inner.decode_index_segment(&wire, index_key)?;
                        let is_return = source.prev == Some(closed.hash)
                            && matches!(source.records.first(), Some(IndexRecord::MemberActive));
                        if is_return {
                            crate::core::storage::finality::validate_active_records(&tx, &source)?;
                            finished = marker.phase == 4;
                            active = Some(SegmentRef {
                                device: own,
                                seq,
                                hash: segment::segment_hash(&wire),
                            });
                        } else if !pending_return {
                            return Err(Error::Corrupted("Return segment differs".into()));
                        }
                        // Otherwise a later closure cut a tail: return afresh.
                    }
                }
            }
        }
        if active.is_none() {
            if self
                .abandoned_source_writes()?
                .iter()
                .any(|(device, _)| *device != own)
                && !self.abandoned_source_return_ready()?
            {
                return Err(Error::Locked(
                    "Local writes depend on an abandoned member source".into(),
                ));
            }
            let (current_dormant, remembered_proof) = {
                let inner = self.lock_inner()?;
                let tx = inner.db.read()?;
                let current_dormant = inner.own_closed_dormant(&tx)?;
                let remembered_proof = if !current_dormant && has_verified_dormant_replacement(&tx)?
                {
                    Some(
                        tx.get_sealed::<Vec<u8>>(Table::Settings, VERIFIED_DORMANT_PROOF_KEY)?
                            .ok_or_else(|| {
                                Error::Corrupted(
                                    "Verified dormant replacement proof is missing".into(),
                                )
                            })?,
                    )
                } else {
                    None
                };
                (current_dormant, remembered_proof)
            };
            let replacement = if current_dormant {
                None
            } else if let Some(bytes) = remembered_proof {
                let proof =
                    crate::core::index::finality::format_anchor::FormatAnchor::from_canonical_with(
                        &bytes,
                        |signed| {
                            crate::core::storage::anchor_archive::resolve_candidate(
                                &self.lock_inner()?.db.read()?,
                                signed,
                            )
                        },
                    )?;
                Some((proof.candidate, bytes))
            } else {
                self.discover_dormant_replacement()?
            };
            let mut inner = self.lock_inner()?;
            let closed = replacement
                .as_ref()
                .and_then(|(candidate, _)| {
                    candidate
                        .frontier
                        .iter()
                        .find(|tip| tip.device == own)
                        .copied()
                })
                .or(crate::core::storage::anchor_archive::closed_position(
                    &inner.db.read()?,
                    own,
                )?)
                .ok_or_else(|| {
                    Error::InvalidConfig("This device has no admitted dormancy".into())
                })?;
            if replacement.is_none() && !inner.own_closed_dormant(&inner.db.read()?)? {
                return Err(Error::InvalidConfig("This device is not dormant".into()));
            }
            let rebuilt_from_archive = {
                let tx = inner.db.read()?;
                let marker = if tx.table_exists(Table::ReturnJournal)? {
                    tx.get_sealed::<crate::core::wire::metadata_generated::LocalReturnJournalEntry>(
                        Table::ReturnJournal,
                        &[],
                    )?
                } else {
                    None
                };
                if let Some(marker) = marker.filter(|marker| marker.phase == 2)
                    && let Some(head) = crate::core::storage::anchor_archive::head(&tx)?
                    && marker.original_record == head.proof.candidate.hash()?
                {
                    super::checkpoint_publication::importer::published_archive_matches(
                        &tx,
                        head.proof.candidate.checkpoint,
                    )?
                } else {
                    false
                }
            };
            if !rebuilt_from_archive {
                {
                    let tx = inner.db.write()?;
                    let replacement_hash = replacement
                        .as_ref()
                        .map(|(candidate, _)| candidate.hash())
                        .transpose()?;
                    stage_return_journal(&inner, &tx, closed, replacement_hash)?;
                    tx.commit()?;
                }
                #[cfg(test)]
                super::pending::crash_checkpoint("return_after_journal");
                inner.refresh_return_pins()?;
                if let Some((_, proof)) = replacement {
                    drop(inner);
                    self.admit_finality_anchor(&proof)?;
                    inner = self.lock_inner()?;
                }
                {
                    let tx = inner.db.write()?;
                    let pending = crate::core::storage::pending::state(&tx)?;
                    crate::core::storage::pending::clear(&tx, &pending)?;
                    // Pages the dropped tail would have carried travel again.
                    crate::core::storage::manifest_pages::mark_compacted_except(
                        &tx,
                        &std::collections::HashSet::new(),
                    )?;
                    let mut membership = inner.membership.clone();
                    super::devices::replay_derived(
                        &tx,
                        &mut membership,
                        inner.vault_id,
                        own,
                        &inner.index_keys,
                        inner
                            .epoch_keys
                            .get(&inner.genesis_key_epoch)
                            .ok_or_else(|| {
                                Error::Corrupted("Replay genesis key is missing".into())
                            })?,
                        true,
                    )?;
                    let mut marker = tx
                    .get_sealed::<crate::core::wire::metadata_generated::LocalReturnJournalEntry>(
                        Table::ReturnJournal,
                        &[],
                    )?
                    .ok_or_else(|| Error::Corrupted("Return journal phase is missing".into()))?;
                    marker.phase = 2;
                    tx.put_sealed(Table::ReturnJournal, &[], &marker)?;
                    tx.commit()?;
                    inner.membership = membership;
                }
            }
            #[cfg(test)]
            super::pending::crash_checkpoint("return_after_rebuild");
            {
                let tx = inner.db.write()?;
                for (key, _) in tx.range_raw(Table::Unpublished, &[], None, usize::MAX)? {
                    let seq = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key)?);
                    if seq > closed.seq {
                        crate::core::storage::unpublished::acknowledge(&tx, own, seq)?;
                    }
                }
                tx.commit()?;
            }
            let _anchor = crate::core::storage::anchor_archive::head(&inner.db.read()?)?
                .ok_or_else(|| Error::Corrupted("Return anchor is missing".into()))?
                .proof
                .candidate
                .hash()?;
            inner.commit(vec![IndexRecord::MemberActive])?;
            #[cfg(test)]
            super::pending::crash_checkpoint("return_after_active");
            let frontier = inner
                .db
                .read()?
                .frontier(&own)?
                .ok_or_else(|| Error::Corrupted("Return frontier is missing".into()))?;
            active = Some(SegmentRef {
                device: own,
                seq: frontier.seq,
                hash: frontier.hash,
            });
        }
        if !finished {
            let rows = {
                let inner = self.lock_inner()?;
                let tx = inner.db.read()?;
                tx.all_sealed::<crate::core::wire::metadata_generated::LocalReturnJournalEntry>(
                    Table::ReturnJournal,
                )?
            };
            let identity_key = {
                let inner = self.lock_inner()?;
                let master = inner
                    .epoch_keys
                    .get(&inner.genesis_key_epoch)
                    .ok_or_else(|| Error::Corrupted("Return history has no genesis key".into()))?;
                crate::core::index::ObjectIdentityKey::from_master(master)?
            };
            let identity_file = crate::core::wire::VersionFile::Key(&identity_key);
            let mut versions = BTreeMap::new();
            for (key, row) in &rows {
                if key.is_empty() || (key.len() == 13 && key[12] == 255 && row.phase == 5) {
                    continue;
                }
                if key.len() != 12 || row.phase != 0 {
                    return Err(Error::Corrupted("Invalid return journal position".into()));
                }
                let body = crate::core::wire::HashedBytes::new(row.original_record.clone());
                if let IndexRecord::Version(version) = {
                    let inner = self.lock_inner()?;
                    crate::core::wire::records::decode_record_with_file(
                        &body,
                        own,
                        identity_file,
                        &crate::core::storage::manifest_pages::StorePages(&inner.db),
                    )?
                } {
                    let mapped = if row.replayed_version.is_empty() {
                        None
                    } else {
                        Some(VersionId(crate::core::helpers::try_bytes_into(
                            &row.replayed_version,
                        )?))
                    };
                    match versions.entry(version.id) {
                        std::collections::btree_map::Entry::Vacant(entry) => {
                            entry.insert((version.file, mapped));
                        }
                        std::collections::btree_map::Entry::Occupied(mut entry) => {
                            if let Some(value) = mapped {
                                if entry.get().1.is_some_and(|old| old != value) {
                                    return Err(Error::Corrupted(
                                        "Return version mapping differs".into(),
                                    ));
                                }
                                entry.insert((version.file, Some(value)));
                            }
                        }
                    }
                }
            }
            for (key, mut row) in rows {
                if key.is_empty() || (key.len() == 13 && key[12] == 255 && row.phase == 5) {
                    continue;
                }
                if key.len() != 12 || row.phase != 0 {
                    return Err(Error::Corrupted("Invalid return journal position".into()));
                }
                if !row.replayed_version.is_empty() || row.expired {
                    continue;
                }
                let body = crate::core::wire::HashedBytes::new(row.original_record.clone());
                let record = {
                    let inner = self.lock_inner()?;
                    crate::core::wire::records::decode_record_with_file(
                        &body,
                        own,
                        identity_file,
                        &crate::core::storage::manifest_pages::StorePages(&inner.db),
                    )?
                };
                let IndexRecord::Version(version) = record else {
                    continue;
                };
                let (mut parents, missing_parent, new_creation, rerooted_identity) = {
                    let inner = self.lock_inner()?;
                    let tx = inner.db.read()?;
                    let mut parents = Vec::new();
                    let mut pending: std::collections::VecDeque<_> =
                        version.parents.iter().copied().collect();
                    let mut visited = std::collections::BTreeSet::new();
                    let mut missing_parent = false;
                    let mut abandoned_parent = false;
                    let mut rerooted_identity = None;
                    while let Some(parent) = pending.pop_front() {
                        if !visited.insert(parent) {
                            continue;
                        }
                        let kept = match versions.get(&parent) {
                            Some((original_file, Some(mapped))) => {
                                if let Some(source) = tx.version(mapped)? {
                                    if *original_file == version.file
                                        && source.record.file != version.file
                                        && source.record.identity.namespace_kind
                                            == version.identity.namespace_kind
                                    {
                                        rerooted_identity =
                                            Some((source.record.file, source.record.identity));
                                    }
                                }
                                *mapped
                            }
                            Some((_, None)) => {
                                missing_parent = true;
                                break;
                            }
                            None => {
                                let key = [RETURN_ANCESTRY_PREFIX, &parent.0].concat();
                                if let Some(ancestor_bytes) =
                                    tx.get_sealed::<Vec<u8>>(Table::Settings, &key)?
                                {
                                    abandoned_parent = true;
                                    for ancestor in ancestor_bytes.chunks(32) {
                                        pending.push_back(VersionId(
                                            crate::core::helpers::try_bytes_into(ancestor)?,
                                        ));
                                    }
                                    continue;
                                }
                                parent
                            }
                        };
                        if !parents.contains(&kept) {
                            parents.push(kept);
                        }
                    }
                    let new_creation = abandoned_parent
                        && rerooted_identity.is_none()
                        && tx.file_state(&version.file)?.is_none();
                    (parents, missing_parent, new_creation, rerooted_identity)
                };
                if new_creation {
                    parents.clear();
                }
                let mut pack_key = key.clone();
                pack_key.push(255);
                let marker = {
                    let inner = self.lock_inner()?;
                    let tx = inner.db.read()?;
                    tx.get_sealed::<crate::core::wire::metadata_generated::LocalReturnJournalEntry>(
                        Table::ReturnJournal,
                        &pack_key,
                    )?
                };
                // Units are named by plaintext: moving their ciphertext to
                // the current epoch never changes the version body.
                let replay_body = version.body.clone();
                let mut pack_names = Vec::new();
                if let Some(marker) = marker {
                    if marker.phase != 5 {
                        return Err(Error::Corrupted("Invalid return pack marker".into()));
                    }
                    let text = std::str::from_utf8(&marker.original_record)
                        .map_err(|_| Error::Corrupted("Invalid return pack names".into()))?;
                    let inner = self.lock_inner()?;
                    let tx = inner.db.read()?;
                    let confirmations = if tx.table_exists(Table::StorePacks)? {
                        tx.all_sealed::<u64>(Table::StorePacks)?
                    } else {
                        Vec::new()
                    };
                    for name in text.lines() {
                        let name = crate::core::index::ObjectName::parse_checked(name)?;
                        let identity = name
                            .pack_id()
                            .filter(|identity| identity.owner() == own)
                            .ok_or_else(|| Error::Corrupted("Invalid return pack name".into()))?;
                        let intern = crate::core::storage::pack_slots::intern_id(&tx, identity)?
                            .ok_or_else(|| {
                                Error::Corrupted("Return pack identity is missing".into())
                            })?;
                        if !confirmations.iter().any(|(key, length)| {
                            key.len() == 24
                                && key[16..] == intern.to_be_bytes()
                                && *length == identity.length_bytes()
                        }) {
                            return Ok(active.ok_or_else(|| {
                                Error::Corrupted("Return segment is missing".into())
                            })?);
                        }
                        pack_names.push(name);
                    }
                    if pack_names.is_empty() {
                        return Err(Error::Corrupted("Return pack names are empty".into()));
                    }
                }
                if !pack_names.is_empty() {
                    self.flush_pending_records()?;
                }
                let mut cached = Vec::new();
                let mut located = true;
                let mut awaiting_upgrade = false;
                let locators = self.known_pack_locators()?;
                // A pack a fence names is not a location: a unit whose body is
                // gone and whose only packs are fenced has expired.
                let fenced = {
                    let inner = self.lock_inner()?;
                    crate::core::storage::anchor_locks::fenced_objects(&inner.db.read()?)?
                };
                if let VersionBody::Content(content) = &replay_body {
                    let (cas, keys) = {
                        let inner = self.lock_inner()?;
                        (Arc::clone(&inner.cas), inner.unit_keys(content)?)
                    };
                    for (ordinal, unit) in content.units.iter().enumerate() {
                        let bytes = match cas.get_cached_chunk(&unit.id)? {
                            Some(bytes) => Some(bytes),
                            None => {
                                let inner = self.lock_inner()?;
                                super::full_storage::read_return_unit(&inner.db.read()?, &unit.id)?
                            }
                        };
                        // Held bytes are opened: a copy's length depends on
                        // its scheme, so only its plaintext shows it is the unit.
                        if let Some(held) = &bytes
                            && keys.open(unit, held.clone(), None).is_err()
                        {
                            return Err(Error::Corrupted(
                                "Journaled content does not open to its unit".into(),
                            ));
                        }
                        // A locator alone proves no plaintext. It still counts
                        // only for this subtree, outside fences, within the
                        // length any copy of the unit may have, and under a
                        // scheme this build opens.
                        let located_as = |opened: bool| {
                            locators.iter().any(|locator| {
                                !fenced.contains(&locator.pack)
                                    && locator.located_units().any(|(hash, _, len, encryption)| {
                                        hash == unit.id
                                            && encryption.subtree == content.subtree
                                            && encryption.scheme.is_opened() == opened
                                            && (!opened
                                                || (u64::from(
                                                    crate::core::index::PACKED_UNIT_OVERHEAD_BYTES,
                                                ) + 1
                                                    ..=unit.stored_len_bound())
                                                    .contains(&len))
                                    })
                            })
                        };
                        if bytes.is_none() && !located_as(true) {
                            if located_as(false) {
                                // Kept only under a scheme a newer build
                                // opens: the content is not gone, so the
                                // version waits for an upgrade instead of
                                // expiring.
                                awaiting_upgrade = true;
                            } else {
                                located = false;
                            }
                        }
                        cached.push((ordinal, unit.id, bytes));
                    }
                }
                if awaiting_upgrade && located && !missing_parent {
                    tracing::warn!(
                        error_code = "return_content_scheme_unsupported",
                        "A returning version's content uses a content scheme this version does not open; upgrade to return it"
                    );
                    continue;
                }
                if missing_parent || !located || (new_creation && version.is_tombstone()) {
                    row.expired = true;
                    let inner = self.lock_inner()?;
                    let tx = inner.db.write()?;
                    tx.put_sealed(Table::ReturnJournal, &key, &row)?;
                    tx.commit()?;
                    continue;
                }
                let remaining = cached
                    .into_iter()
                    .filter_map(|(ordinal, hash, bytes)| {
                        bytes
                            .filter(|_| {
                                !locators.iter().any(|locator| {
                                    pack_names.contains(&locator.pack)
                                        && locator.units().iter().any(|(unit, _, _)| *unit == hash)
                                })
                            })
                            .map(|bytes| (ordinal, hash, bytes))
                    })
                    .collect::<Vec<_>>();
                if !remaining.is_empty() {
                    // Isolate these units from any existing producer tail.
                    self.flush_repair_pack()?;
                    let VersionBody::Content(content) = &replay_body else {
                        return Err(Error::Corrupted("Return pack has no content body".into()));
                    };
                    let (epoch, keys) = {
                        let inner = self.lock_inner()?;
                        (inner.current_epoch, inner.unit_keys(content)?)
                    };
                    let mut packs = Vec::new();
                    for (ordinal, hash, mut bytes) in remaining {
                        let unit = content.units[ordinal];
                        // The version names the plaintext; only the ciphertext
                        // moves to the current epoch.
                        if keys.encryption_of(&hash, &bytes)?.epoch != epoch {
                            let mut plaintext = keys.open(&unit, bytes, None)?;
                            bytes = keys
                                .seal_named(epoch, unit.id, std::mem::take(&mut *plaintext))?
                                .2;
                        }
                        packs.extend(self.append_remote_pack_unit(hash, &bytes)?);
                    }
                    if let Some(pack) = self.flush_repair_pack()? {
                        packs.push(pack);
                    }
                    if packs.is_empty() {
                        return Err(Error::Corrupted("Return pack is missing".into()));
                    }
                    pack_names.extend(packs.iter().map(|pack| pack.locator.pack));
                    let names = pack_names
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join("\n");
                    let inner = self.lock_inner()?;
                    let tx = inner.db.write()?;
                    tx.put_sealed(
                        Table::ReturnJournal,
                        &pack_key,
                        &crate::core::wire::metadata_generated::LocalReturnJournalEntry {
                            phase: 5,
                            original_record: names.into_bytes(),
                            ..Default::default()
                        },
                    )?;
                    // Moving ciphertext to the current epoch keeps the version:
                    // it names plaintext units.
                    tx.commit()?;
                    return Ok(active
                        .ok_or_else(|| Error::Corrupted("Return segment is missing".into()))?);
                }
                let mut inner = self.lock_inner()?;
                let (file, identity) = if new_creation
                    && version.identity.namespace_kind == crate::core::index::NamespaceKind::Path
                {
                    inner.new_path_identity(replay_body.entry_kind())?
                } else {
                    rerooted_identity.unwrap_or((version.file, version.identity.clone()))
                };
                let replay = VersionRecord::new_with_identity(
                    file,
                    parents,
                    version.path.clone(),
                    replay_body,
                    identity,
                )?;
                let replayed = replay.id;
                row.replayed_version = replayed.0.to_vec();
                let epoch = inner.current_epoch;
                let now = inner.clock.now_ms();
                let prior = {
                    let tx = inner.db.read()?;
                    if let Some(state) = tx.file_state(&version.file)? {
                        tx.version(&state.current)?
                            .filter(|source| source.device != own)
                            .map(|source| source.record.id)
                    } else {
                        None
                    }
                };
                let mut mark = |tx: &WriteTx<'_>| {
                    if let Some(prior) = prior {
                        if tx.file_state(&version.file)?.is_some_and(|state| {
                            state.current == replayed && state.heads.contains(&prior)
                        }) {
                            row.displaced_version = prior.0.to_vec();
                        }
                    }
                    tx.put_sealed(Table::ReturnJournal, &key, &row)
                };
                inner.commit_with_preparation(
                    vec![IndexRecord::Version(replay)],
                    Some(now),
                    epoch,
                    &[],
                    || {},
                    CommitPreparation::AtomicLocal(&mut mark),
                )?;
                #[cfg(test)]
                super::pending::crash_checkpoint("return_during_replay");
                inner.refresh_return_pins()?;
                versions.insert(version.id, (version.file, Some(replayed)));
            }
            let inner = self.lock_inner()?;
            let tx = inner.db.write()?;
            let mut marker = tx
                .get_sealed::<crate::core::wire::metadata_generated::LocalReturnJournalEntry>(
                    Table::ReturnJournal,
                    &[],
                )?
                .ok_or_else(|| Error::Corrupted("Return phase is missing".into()))?;
            if marker.phase != 3 {
                return Err(Error::Corrupted("Return replay phase differs".into()));
            }
            let end = crate::core::helpers::prefix_end(RETURN_ANCESTRY_PREFIX);
            for (key, _) in tx.range_raw(
                Table::Settings,
                RETURN_ANCESTRY_PREFIX,
                Some(&end),
                usize::MAX,
            )? {
                tx.remove_raw(Table::Settings, &key)?;
            }
            marker.phase = 4;
            tx.put_sealed(Table::ReturnJournal, &[], &marker)?;
            tx.commit()?;
        }
        Ok(active.ok_or_else(|| Error::Corrupted("Return segment is missing".into()))?)
    }

    /// Declare a member dormant at its locally observed last position.
    pub fn publish_member_dormant(
        &self,
        target: DeviceId,
    ) -> Result<crate::core::index::SegmentRef> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            let mut inner = self.lock_inner()?;
            inner.flush_pending_records()?;
            if !inner.membership.is_authorized(&target, u64::MAX) {
                return Err(Error::PermissionDenied(
                    "Target is not an active member".into(),
                ));
            }
            if target != inner.device_id && !inner.membership.can_manage_devices(&inner.device_id) {
                return Err(Error::PermissionDenied(
                    "Management authority required".into(),
                ));
            }
            let now = inner.clock.now_ms();
            let value = {
                let tx = inner.db.read()?;
                let frontier = tx.frontier(&target)?.ok_or_else(|| {
                    Error::InvalidConfig("Member has no observed position".into())
                })?;
                if frontier.seq == 0 || frontier.applied_seq != frontier.seq {
                    return Err(Error::InvalidConfig(
                        "Member position is not completely applied".into(),
                    ));
                }
                let meta = tx.segment_meta(&target, frontier.seq)?.ok_or_else(|| {
                    Error::Corrupted("Member position metadata is missing".into())
                })?;
                if meta.hash != frontier.hash {
                    return Err(Error::Corrupted("Member position metadata differs".into()));
                }
                crate::core::index::finality::MemberDormant {
                    device: target,
                    last_position: SegmentRef {
                        device: target,
                        seq: frontier.seq,
                        hash: frontier.hash,
                    },
                    last_position_epoch_ms: meta.time_ms,
                    observed_epoch_ms: now,
                    offline_member_max_ms: inner.membership.vault_policy.offline_member_max_ms,
                }
            };
            inner.commit(vec![IndexRecord::MemberDormant(value)])?;
            inner.flush_pending_records()?;
            let tx = inner.db.read()?;
            let frontier = tx
                .frontier(&inner.device_id)?
                .ok_or_else(|| Error::Corrupted("Dormancy carrier is missing".into()))?;
            Ok(SegmentRef {
                device: inner.device_id,
                seq: frontier.seq,
                hash: frontier.hash,
            })
        })
    }

    /// Effective authenticated policy, or the defaults when no policy exists.
    pub fn vault_policy(&self) -> Result<VaultPolicy> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            Ok(self.lock_inner()?.membership.vault_policy.clone())
        })
    }

    /// Publish a policy with management authority.
    pub fn set_vault_policy(&self, policy: VaultPolicy) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            policy.validate_for_publication()?;
            let mut inner = self.lock_inner()?;
            inner.flush_pending_records()?;
            if !inner.membership.can_manage_devices(&inner.device_id) {
                return Err(Error::PermissionDenied(
                    "Management authority required".into(),
                ));
            }
            inner.commit(vec![IndexRecord::VaultPolicy(policy)])?;
            Ok(())
        })
    }

    /// Open an overdue epoch once from a device with rotation authority.
    /// Sync calls this after learning remote authority and before publishing.
    pub fn rotate_epoch_if_due(&self) -> Result<bool> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            let mut inner = self.lock_inner()?;
            let rotation_ms = inner.membership.vault_policy.key_epoch_rotation_ms;
            if rotation_ms == 0 || !inner.membership.can_rotate_epoch(&inner.device_id) {
                return Ok(false);
            }
            let authority = inner
                .membership
                .epochs
                .get(&inner.current_epoch)
                .ok_or_else(|| Error::Corrupted("Current epoch authority missing".into()))?;
            let opened_at = match &authority.record {
                IndexRecord::EpochKeys { .. } | IndexRecord::Genesis => authority.time_ms,
                _ => return Err(Error::Corrupted("Invalid epoch authority".into())),
            };
            let Some(deadline) = opened_at.checked_add(rotation_ms) else {
                return Ok(false);
            };
            if inner.clock.now_ms() < deadline {
                return Ok(false);
            }
            let public = inner.membership.recovery_pk;
            let verify = inner.membership.recovery_verify_pk;
            let records = inner.new_epoch_records(public, verify, None, None)?;
            inner.commit(records)?;
            Ok(true)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::index::{ImportOutcome, encode_record_body};
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn dormant_return_journal_preserves_unsigned_own_operations() -> Result<()> {
        use crate::core::wire::metadata_generated::LocalReturnJournalEntry;
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        let own = vault.device_id()?;
        let closed = vault
            .local_frontier()?
            .into_iter()
            .find(|tip| tip.device == own)
            .ok_or(Error::Aborted)?;
        let mut options = vault.write_options()?;
        options.publisher.publish_window_ms = 60_000;
        vault.set_write_options(options)?;
        vault.write_file("unsigned", b"keep the pending body")?;
        let unit = vault.content_units("unsigned")?[0];
        let key = {
            let mut inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            let pending = crate::core::storage::pending::load(&tx, own)?;
            assert!(pending.state.planned_sequence > closed.seq);
            let index = pending
                .bodies
                .iter()
                .position(|body| {
                    matches!(
                        crate::core::wire::records::decode_record_with_file(
                            body,
                            own,
                            tx.crypto().version_file(),
                            &crate::core::storage::manifest_pages::TxPages(&tx),
                        ),
                        Ok(IndexRecord::Version(_))
                    )
                })
                .ok_or(Error::Aborted)?;
            let key = [
                pending.state.planned_sequence.to_be_bytes().as_slice(),
                (index as u32).to_be_bytes().as_slice(),
            ]
            .concat();
            for _ in 0..2 {
                stage_return_journal(&inner, &tx, closed, None)?;
            }
            let row = tx
                .get_sealed::<LocalReturnJournalEntry>(Table::ReturnJournal, &key)?
                .ok_or(Error::Aborted)?;
            assert_eq!(row.original_record, pending.bodies[index].body());
            assert_eq!(
                row.committed_epoch_ms,
                pending.commits[index].commit_time_ms
            );
            tx.commit()?;
            inner.refresh_return_pins()?;
            assert!(inner.return_pins.contains(&unit));
            key
        };
        vault.close()?;
        let reopened = Vault::open(root.path(), "pw")?;
        let inner = reopened.lock_inner()?;
        assert!(inner.return_pins.contains(&unit));
        assert!(
            inner
                .db
                .read()?
                .get_sealed::<LocalReturnJournalEntry>(Table::ReturnJournal, &key)?
                .is_some()
        );
        Ok(())
    }

    struct TestClock(AtomicU64);
    impl Clock for TestClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }
    fn exchange(from: &Vault, to: &Vault) {
        let mut pending: Vec<_> = from
            .export_segments_since(&[])
            .unwrap()
            .into_iter()
            .map(|(_, bytes)| bytes)
            .collect();
        for _ in 0..20 {
            pending.retain(|bytes| {
                matches!(
                    to.import_segment(bytes).unwrap(),
                    ImportOutcome::Deferred { .. }
                )
            });
            if pending.is_empty() {
                return;
            }
        }
        panic!("Deferred policy fixture segments remain");
    }
    fn pair(root: &std::path::Path, clock: Arc<TestClock>) -> (Vault, Vault) {
        let a = Vault::create_with_clock(root.join("a"), "pw", clock).unwrap();
        let pending = crate::core::vault::PendingDevice::new("b").unwrap();
        let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
        let b = pending
            .complete(
                root.join("b"),
                "pw",
                &bundle,
                crate::core::LogicalArtifactLimits::default(),
            )
            .unwrap();
        (a, b)
    }
    fn policy(days: u64) -> VaultPolicy {
        VaultPolicy {
            key_epoch_rotation_ms: days * crate::core::DAY_MS,
            ..Default::default()
        }
    }

    #[test]
    fn reclamation_records_apply_to_local_tables() {
        use crate::core::index::finality::{ReclamationCompleted, ReclamationPlan};
        use crate::core::storage::metadata_store::{Table, TxRead};
        let root = tempfile::tempdir().unwrap();
        let clock = Arc::new(TestClock(AtomicU64::new(1000)));
        let (a, b) = pair(root.path(), clock);
        let plan = ReclamationPlan {
            previous_anchor: [5; 32],
            store: crate::core::StoreId([6; 16]),
            dead_packs: crate::core::index::finality::retained_state::PageList {
                count: 1,
                depth: 0,
                top: Some(ObjectName::CheckpointData {
                    hash: [7; 32],
                    len: 116,
                }),
            },
            repacked_packs: Default::default(),
            superseded_objects: Default::default(),
            delete_count: 3,
            delete_bytes: 300,
            not_before_epoch_ms: 1000,
        };
        let identity = plan.identity().unwrap();
        let completed = ReclamationCompleted { plan: identity };
        {
            let mut inner = a.lock_inner().unwrap();
            inner
                .commit(vec![
                    IndexRecord::ReclamationPlan(plan.clone()),
                    IndexRecord::ReclamationCompleted(completed.clone()),
                ])
                .unwrap();
            inner.flush_pending_records().unwrap();
        }
        exchange(&a, &b);
        let author = a.device_id().unwrap();
        for vault in [&a, &b] {
            let inner = vault.lock_inner().unwrap();
            let tx = inner.db.read().unwrap();
            let stored = crate::core::storage::reclamation_plans::plan(&tx, &identity)
                .unwrap()
                .unwrap();
            assert_eq!(stored.plan, plan);
            assert_eq!(stored.position.author, author);
            assert_eq!(tx.row_count(Table::ReclamationPlans).unwrap(), 1);
            assert_eq!(tx.row_count(Table::ReclamationCompletions).unwrap(), 1);
        }
    }

    #[test]
    fn due_rotation_by_either_member_wraps_every_survivor_and_old_key_cannot_open_content() {
        for by_b in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let clock = Arc::new(TestClock(AtomicU64::new(1000)));
            let a = Vault::create_with_clock(root.path().join("a"), "pw", clock.clone()).unwrap();
            let pending = crate::core::vault::PendingDevice::new("writer")
                .unwrap()
                .with_owner_label("other");
            let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
            let b = pending
                .complete(root.path().join("b"), "pw", &bundle, Default::default())
                .unwrap();
            b.set_clock(clock.clone()).unwrap();
            assert!(b.set_vault_policy(policy(1)).is_err());
            assert_eq!(a.vault_policy().unwrap(), VaultPolicy::default());
            assert!(!a.rotate_epoch_if_due().unwrap());
            a.set_up_recovery_key().unwrap();
            let old = {
                let inner = a.lock_inner().unwrap();
                inner.epoch_keys[&inner.current_epoch].snapshot()
            };
            a.set_vault_policy(policy(1)).unwrap();
            exchange(&a, &b);
            clock.0.store(1000 + 86_400_000 - 1, Ordering::SeqCst);
            assert!(!a.rotate_epoch_if_due().unwrap());
            clock.0.fetch_add(1, Ordering::SeqCst);
            let (writer, reader) = if by_b { (&b, &a) } else { (&a, &b) };
            assert!(writer.rotate_epoch_if_due().unwrap());
            let epoch = writer.current_epoch().unwrap();
            assert_ne!(epoch, writer.lock_inner().unwrap().genesis_key_epoch);
            assert!(!writer.rotate_epoch_if_due().unwrap());
            {
                let inner = writer.lock_inner().unwrap();
                let authority = &inner.membership.epochs[&epoch];
                let IndexRecord::EpochKeys {
                    wraps,
                    recovery_wrap,
                    ..
                } = &authority.record
                else {
                    panic!("Expected epoch")
                };
                assert_eq!(authority.time_ms, clock.now_ms());
                assert_eq!(wraps.len(), 2);
                assert!(authority.excluded.is_empty());
                assert!(!recovery_wrap.is_empty());
            }
            writer.write_file("new", b"new epoch content").unwrap();
            assert_eq!(writer.read_file("new").unwrap(), b"new epoch content");
            exchange(writer, reader);
            assert_eq!(reader.current_epoch().unwrap(), epoch);
            assert!(reader.has_epoch_key(epoch).unwrap());
            let version = writer.head("new").unwrap().version;
            let inner = writer.lock_inner().unwrap();
            let live = inner.db.read().unwrap().version(&version).unwrap().unwrap();
            let body = live.record.content().unwrap();
            let keys = inner.unit_keys(body).unwrap();
            for unit in &body.units {
                let ciphertext = inner.cas.get_chunk(&unit.id).unwrap().unwrap();
                // The AAD binds the epoch: opening under the new one proves it.
                assert_eq!(
                    keys.encryption_of(&unit.id, &ciphertext).unwrap().epoch,
                    epoch
                );
            }
            let _ = old;
        }
    }

    #[test]
    fn simultaneous_due_epochs_converge_without_repeated_rotation() {
        let root = tempfile::tempdir().unwrap();
        let clock = Arc::new(TestClock(AtomicU64::new(1000)));
        let (a, b) = pair(root.path(), clock.clone());
        a.set_vault_policy(policy(1)).unwrap();
        exchange(&a, &b);
        clock.0.store(86_401_000, Ordering::SeqCst);
        assert!(a.rotate_epoch_if_due().unwrap());
        assert!(b.rotate_epoch_if_due().unwrap());
        assert_ne!(a.current_epoch().unwrap(), b.current_epoch().unwrap());
        exchange(&a, &b);
        exchange(&b, &a);
        exchange(&a, &b);
        assert_eq!(a.current_epoch().unwrap(), b.current_epoch().unwrap());
        assert!(!a.rotate_epoch_if_due().unwrap());
        assert!(!b.rotate_epoch_if_due().unwrap());
        let expected = a.current_epoch().unwrap();
        let count = a.lock_inner().unwrap().membership.epochs.len();
        assert_eq!(count, 3);
        drop(a);
        drop(b);
        let a = Vault::open_with_clock(root.path().join("a"), "pw", clock.clone()).unwrap();
        let b = Vault::open_with_clock(root.path().join("b"), "pw", clock).unwrap();
        assert_eq!(a.current_epoch().unwrap(), expected);
        assert_eq!(b.current_epoch().unwrap(), expected);
    }

    #[test]
    fn policy_causal_maxima_then_time_then_original_body_hash_survive_reopen_and_replay() {
        for equal_time in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let clock = Arc::new(TestClock(AtomicU64::new(1000)));
            let (a, b) = pair(root.path(), clock.clone());
            a.set_vault_policy(policy(90)).unwrap();
            if !equal_time {
                clock.0.store(2000, Ordering::SeqCst);
            }
            b.set_vault_policy(policy(30)).unwrap();
            let pa = a.vault_policy().unwrap();
            let pb = b.vault_policy().unwrap();
            let hash = |p: &VaultPolicy| {
                *blake3::hash(
                    encode_record_body(
                        &IndexRecord::VaultPolicy(p.clone()),
                        a.device_id().unwrap(),
                    )
                    .unwrap()
                    .body(),
                )
                .as_bytes()
            };
            let time_a = 1000u64;
            let time_b = if equal_time { 1000u64 } else { 2000u64 };
            let expected = if (time_a, hash(&pa)) > (time_b, hash(&pb)) {
                pa
            } else {
                pb
            };
            exchange(&a, &b);
            exchange(&b, &a);
            assert_eq!(a.vault_policy().unwrap(), expected);
            assert_eq!(b.vault_policy().unwrap(), expected);
            // A causally later policy wins even with an earlier wall clock.
            clock.0.store(1, Ordering::SeqCst);
            a.set_vault_policy(policy(45)).unwrap();
            exchange(&a, &b);
            assert_eq!(
                b.vault_policy().unwrap().key_epoch_rotation_ms,
                45 * crate::core::DAY_MS
            );
            b.fsck(true).unwrap();
            assert_eq!(b.vault_policy().unwrap(), a.vault_policy().unwrap());
            drop(a);
            drop(b);
            let a = Vault::open(root.path().join("a"), "pw").unwrap();
            assert_eq!(
                a.vault_policy().unwrap().key_epoch_rotation_ms,
                45 * crate::core::DAY_MS
            );
        }
    }

    #[test]
    fn invalid_and_revoked_policy_publishers_cannot_change_the_policy() {
        let root = tempfile::tempdir().unwrap();
        let clock = Arc::new(TestClock(AtomicU64::new(1000)));
        let (a, b) = pair(root.path(), clock);
        assert!(
            a.set_vault_policy(VaultPolicy {
                recovery_notice_ms: 0,
                ..Default::default()
            })
            .is_err()
        );
        // B's policy is beyond A's observed cutoff and must disappear on replay.
        b.set_vault_policy(policy(1)).unwrap();
        a.revoke_device(b.device_id().unwrap()).unwrap();
        exchange(&b, &a);
        exchange(&a, &b);
        assert_eq!(a.vault_policy().unwrap(), VaultPolicy::default());
        assert_eq!(b.vault_policy().unwrap(), VaultPolicy::default());
        assert!(b.set_vault_policy(policy(1)).is_err());
        assert!(!b.rotate_epoch_if_due().unwrap());
    }
    #[test]
    fn provisional_recovery_cannot_publish_policy_or_reset_an_epochs_opening_time() {
        let root = tempfile::tempdir().unwrap();
        let start_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(1_700_000_000_000, |d| d.as_millis() as u64);
        let clock = Arc::new(TestClock(AtomicU64::new(start_ms)));
        let (a, b) = pair(root.path(), clock.clone());
        let recovery = a.set_up_recovery_key().unwrap();
        a.set_vault_policy(policy(1)).unwrap();
        let recovered = Vault::join_with_recovery_key(
            root.path().join("recovered"),
            "pw",
            "recovered",
            &a.init_info().unwrap(),
            &recovery,
            &a.recovery_join_objects(crate::core::LogicalArtifactLimits::default())
                .unwrap(),
            crate::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
        recovered.set_clock(clock.clone()).unwrap();
        assert!(recovered.set_vault_policy(policy(30)).is_err());
        // A signed policy from the provisional identity still has no authority.
        recovered
            .lock_inner()
            .unwrap()
            .commit_with_time(
                vec![IndexRecord::VaultPolicy(VaultPolicy {
                    key_epoch_rotation_ms: 30 * crate::core::DAY_MS,
                    recovery_notice_ms: 7 * crate::core::DAY_MS,
                    ..Default::default()
                })],
                Some(clock.now_ms().saturating_add(1_000)),
            )
            .unwrap();
        assert_eq!(
            recovered.vault_policy().unwrap().key_epoch_rotation_ms,
            crate::core::DAY_MS
        );
        let rotate_ms = start_ms + 86_401_000;
        clock.0.store(rotate_ms, Ordering::SeqCst);
        assert!(!recovered.rotate_epoch_if_due().unwrap());
        assert!(a.rotate_epoch_if_due().unwrap());
        let epoch = a.current_epoch().unwrap();
        exchange(&a, &b);
        let supplement = a.lock_inner().unwrap().membership.epochs[&epoch]
            .record
            .clone();
        b.lock_inner()
            .unwrap()
            .commit_with_time(vec![supplement], Some(rotate_ms + 1_000))
            .unwrap();
        exchange(&b, &a);
        let inner = a.lock_inner().unwrap();
        let authority = &inner.membership.epochs[&epoch];
        assert!(matches!(authority.record, IndexRecord::EpochKeys { .. }));
        assert_eq!(authority.time_ms, rotate_ms);
        assert!(
            inner
                .authority_events()
                .unwrap()
                .iter()
                .filter(|event| event.device == b.device_id().unwrap())
                .all(|event| !inner.membership.accepts_epoch_keys(event))
        );
    }
    #[test]
    fn dormancy_record_rules_import() {
        use crate::core::index::{finality::MemberDormant, segment};
        for (self_declaration, wrong_time, wrong_policy, too_early) in [
            (true, false, false, false),
            (false, false, false, false),
            (false, true, false, false),
            (false, false, true, false),
            (false, false, false, true),
        ] {
            let root = tempfile::tempdir().unwrap();
            let clock = Arc::new(TestClock(AtomicU64::new(1000)));
            let (a, b) = pair(root.path(), clock.clone());
            a.set_vault_policy(VaultPolicy {
                offline_member_max_ms: crate::core::DAY_MS,
                ..Default::default()
            })
            .unwrap();
            b.write_file("position", b"present").unwrap();
            b.flush_pending_records().unwrap();
            exchange(&a, &b);
            exchange(&b, &a);
            clock.0.store(
                if wrong_policy {
                    172_801_000
                } else {
                    86_401_000
                },
                Ordering::SeqCst,
            );
            let (writer, reader) = if self_declaration { (&b, &a) } else { (&a, &b) };
            let target = b.device_id().unwrap();
            let reference = writer
                .local_frontier()
                .unwrap()
                .into_iter()
                .find(|point| point.device == target)
                .unwrap();
            let prior = writer
                .export_segments_since(&[])
                .unwrap()
                .into_iter()
                .filter(|(_, bytes)| {
                    segment::verify_signature(bytes).unwrap().device == writer.device_id().unwrap()
                })
                .max_by_key(|(_, bytes)| segment::verify_signature(bytes).unwrap().seq)
                .unwrap()
                .1;
            let wire = {
                let inner = writer.lock_inner().unwrap();
                let tx = inner.db.read().unwrap();
                let last_time = tx
                    .segment_meta(&target, reference.seq)
                    .unwrap()
                    .unwrap()
                    .time_ms;
                let header = segment::verify_signature(&prior).unwrap();
                let key = &inner.index_keys[&header.epoch];
                let mut source = inner.decode_index_segment(&prior, key).unwrap();
                source.seq += 1;
                source.prev = Some(segment::segment_hash(&prior));
                source.time_ms = clock.now_ms();
                source.records = vec![IndexRecord::MemberDormant(MemberDormant {
                    device: target,
                    last_position: reference,
                    last_position_epoch_ms: last_time + u64::from(wrong_time),
                    observed_epoch_ms: if self_declaration {
                        0
                    } else {
                        clock.now_ms() + u64::from(wrong_time) - u64::from(too_early)
                    },
                    offline_member_max_ms: if wrong_policy { 2 } else { 1 } * crate::core::DAY_MS,
                })];
                source.record_bodies.clear();
                source.record_commits.clear();
                crate::core::storage::source_clocks::prepare(&tx, &mut source).unwrap();
                source.prepare_record_bodies().unwrap();
                segment::encode(&source, key, inner.device().unwrap()).unwrap()
            };
            if wrong_time || too_early {
                assert!(reader.import_segment(&wire).is_err());
            } else {
                assert_eq!(
                    reader.import_segment(&wire).unwrap(),
                    ImportOutcome::Imported
                );
                assert_eq!(
                    reader.lock_inner().unwrap().membership.is_dormant(&target),
                    !wrong_policy
                );
                let proof = reader
                    .export_peer_authority_proof(Default::default())
                    .unwrap();
                assert!(
                    proof
                        .iter()
                        .any(|bytes| segment::segment_hash(bytes) == reference.hash)
                );
            }
        }
    }

    #[test]
    fn dormancy_record_rules_no_management_authority() {
        use crate::core::index::finality::MemberDormant;
        let root = tempfile::tempdir().unwrap();
        let start_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(1_700_000_000_000, |d| d.as_millis() as u64);
        let clock = Arc::new(TestClock(AtomicU64::new(start_ms)));
        let (a, _) = pair(root.path(), clock.clone());
        let recovery = a.set_up_recovery_key().unwrap();
        a.set_vault_policy(VaultPolicy {
            offline_member_max_ms: crate::core::DAY_MS,
            ..Default::default()
        })
        .unwrap();
        let recovered = Vault::join_with_recovery_key(
            root.path().join("recovered"),
            "pw",
            "recovered",
            &a.init_info().unwrap(),
            &recovery,
            &a.recovery_join_objects(Default::default()).unwrap(),
            Default::default(),
        )
        .unwrap();
        recovered.set_clock(clock.clone()).unwrap();
        exchange(&a, &recovered);
        exchange(&recovered, &a);
        let target = a.device_id().unwrap();
        let position = recovered
            .local_frontier()
            .unwrap()
            .into_iter()
            .find(|point| point.device == target)
            .unwrap();
        let time = recovered
            .lock_inner()
            .unwrap()
            .db
            .read()
            .unwrap()
            .segment_meta(&target, position.seq)
            .unwrap()
            .unwrap()
            .time_ms;
        clock.0.store(time + 86_400_000, Ordering::SeqCst);
        {
            let mut inner = recovered.lock_inner().unwrap();
            assert!(!inner.membership.can_manage_devices(&inner.device_id));
            inner
                .commit(vec![IndexRecord::MemberDormant(MemberDormant {
                    device: target,
                    last_position: position,
                    last_position_epoch_ms: time,
                    observed_epoch_ms: clock.now_ms(),
                    offline_member_max_ms: crate::core::DAY_MS,
                })])
                .unwrap();
        }
        exchange(&recovered, &a);
        assert!(!a.lock_inner().unwrap().membership.is_dormant(&target));
    }
    #[test]
    fn publish_member_dormant_checks_position_time_and_authority() {
        for self_declaration in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let clock = Arc::new(TestClock(AtomicU64::new(1000)));
            let (a, b) = pair(root.path(), clock.clone());
            a.set_vault_policy(VaultPolicy {
                offline_member_max_ms: crate::core::DAY_MS,
                ..Default::default()
            })
            .unwrap();
            b.write_file("position", b"present").unwrap();
            b.flush_pending_records().unwrap();
            exchange(&a, &b);
            exchange(&b, &a);
            let target = b.device_id().unwrap();
            let writer = if self_declaration { &b } else { &a };
            let position = writer
                .local_frontier()
                .unwrap()
                .into_iter()
                .find(|p| p.device == target)
                .unwrap();
            if !self_declaration {
                assert!(writer.publish_member_dormant(target).is_err());
                clock.0.fetch_add(86_400_000, Ordering::SeqCst);
            }
            let carrier = writer.publish_member_dormant(target).unwrap();
            let (_, wire) = writer
                .segment(&carrier.device, carrier.seq)
                .unwrap()
                .unwrap();
            let inner = writer.lock_inner().unwrap();
            let header = segment::verify_signature(&wire).unwrap();
            let source = inner
                .decode_index_segment(&wire, &inner.index_keys[&header.epoch])
                .unwrap();
            let IndexRecord::MemberDormant(value) = &source.records[0] else {
                panic!("Expected dormancy record")
            };
            assert_eq!(value.last_position, position);
            assert_eq!(value.offline_member_max_ms, crate::core::DAY_MS);
            if self_declaration {
                assert_eq!(carrier.seq, position.seq + 1);
                assert_eq!(source.prev, Some(position.hash));
            }
        }
        let root = tempfile::tempdir().unwrap();
        let start_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(1_700_000_000_000, |d| d.as_millis() as u64);
        let clock = Arc::new(TestClock(AtomicU64::new(start_ms)));
        let (a, _) = pair(root.path(), clock.clone());
        let recovery = a.set_up_recovery_key().unwrap();
        a.set_vault_policy(VaultPolicy {
            offline_member_max_ms: crate::core::DAY_MS,
            ..Default::default()
        })
        .unwrap();
        let recovered = Vault::join_with_recovery_key(
            root.path().join("recovered"),
            "pw",
            "recovered",
            &a.init_info().unwrap(),
            &recovery,
            &a.recovery_join_objects(Default::default()).unwrap(),
            Default::default(),
        )
        .unwrap();
        recovered.set_clock(clock.clone()).unwrap();
        exchange(&a, &recovered);
        clock.0.fetch_add(86_400_000, Ordering::SeqCst);
        assert!(matches!(
            recovered.publish_member_dormant(a.device_id().unwrap()),
            Err(Error::PermissionDenied(_))
        ));
    }
}

impl VaultInner {
    // Journal originals are absent from the rebuilt index. Keep their cached
    // bodies pinned across ordinary cache maintenance and reconstruct the
    // pins from the sealed journal whenever the vault opens.
    pub(super) fn refresh_return_pins(&mut self) -> Result<()> {
        let tx = self.db.read()?;
        let mut wanted = std::collections::BTreeSet::new();
        if tx.table_exists(Table::ReturnJournal)? {
            for (key, row) in tx
                .all_sealed::<crate::core::wire::metadata_generated::LocalReturnJournalEntry>(
                    Table::ReturnJournal,
                )?
            {
                if key.is_empty() || (key.len() == 13 && key[12] == 255 && row.phase == 5) {
                    continue;
                }
                if key.len() != 12 || row.phase != 0 {
                    return Err(Error::Corrupted("Invalid return journal position".into()));
                }
                if !row.replayed_version.is_empty() {
                    continue;
                }
                let body = crate::core::wire::HashedBytes::new(row.original_record);
                if let IndexRecord::Version(version) =
                    crate::core::wire::records::decode_record_with_file(
                        &body,
                        self.device_id,
                        tx.crypto().version_file(),
                        &crate::core::storage::manifest_pages::TxPages(&tx),
                    )?
                {
                    if let Some(content) = version.content() {
                        wanted.extend(content.units.iter().map(|unit| unit.id));
                    }
                }
            }
        }
        drop(tx);
        let added = wanted
            .difference(&self.return_pins)
            .copied()
            .collect::<Vec<_>>();
        let removed = self
            .return_pins
            .difference(&wanted)
            .copied()
            .collect::<Vec<_>>();
        self.cas.pin_runtime_chunks(&added)?;
        self.return_pins = wanted;
        self.cas.unpin_runtime_chunks(&removed)?;
        Ok(())
    }
}
