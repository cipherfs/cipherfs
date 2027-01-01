//! Accepting segments and materializing FILES, PATHS and VERSIONS.
//!
//! A segment is accepted only in its device's chain order and only after
//! every exact dependency is applied. Signed complete causal pasts include
//! transitive and predecessor history even when the authored deps are sparse.

use super::ids::{DeviceId, FileId, KeyEpoch, SegmentRef, VaultId, VersionId};
use super::membership::MembershipView;
use super::records::{IndexRecord, VersionRecord};
use super::segment::{Segment, decode_index_segment};
use super::select::{Ancestor, Candidate, CausalOrder, precedes, present, select_current};
use crate::core::storage::metadata_store::{
    FileState, FrontierEntry, SegmentMeta, StoredVersion, Table, TxRead, WriteTx, segment_key,
};
use crate::core::storage::namespace_index;
use crate::core::{Error, Result, wire::HashedBytes};
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

mod control;
pub(in crate::core) use control::apply_original_control;

/// Result of offering one segment to the local index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportOutcome {
    /// The segment was new and is now accepted.
    Imported,
    /// The same segment was already accepted.
    Duplicate,
    /// Earlier segments must be imported first; retry later.
    Deferred {
        /// (device, seq) positions that must be applied first.
        missing: Vec<(DeviceId, u64)>,
    },
    /// An authenticated segment belongs to an abandoned closed-member chain.
    Ignored,
    /// A vote lock temporarily holds this source until the anchor is resolved.
    Held,
    /// The segment is authentic but not acceptable, such as a rollback, a
    /// fork of an accepted chain or a record from a non-member.
    Rejected(String),
}

/// Causal order read from accepted segment metadata.
pub(in crate::core) struct TxCausal<'t, T: TxRead>(pub(in crate::core) &'t T);

impl<T: TxRead> CausalOrder for TxCausal<'_, T> {
    fn happened_before(&self, earlier: &Candidate, later: &Candidate) -> bool {
        precedes(
            earlier,
            later,
            || match crate::core::storage::source_clocks::at(self.0, later.device, later.seq) {
                Ok(frontier) => frontier
                    .iter()
                    .any(|dep| dep.device == earlier.device && dep.seq >= earlier.seq),
                _ => false,
            },
        )
    }
}

pub(in crate::core) fn candidate(tx: &impl TxRead, version: &StoredVersion) -> Result<Candidate> {
    crate::core::storage::version_order::candidate(tx, version)
}

/// [`candidate`] for choosing the shown version: it also knows whether the
/// content has expired.
pub(in crate::core) fn selection_candidate(
    tx: &impl TxRead,
    version: &StoredVersion,
) -> Result<Candidate> {
    let mut candidate = candidate(tx, version)?;
    if let Some(body) = version.record.content() {
        candidate.expired = crate::core::storage::anchor_locks::content_expired(tx, &body.units)?;
    }
    Ok(candidate)
}

fn load_version(tx: &impl TxRead, id: &VersionId) -> Result<StoredVersion> {
    tx.version(id)?
        .ok_or_else(|| Error::Corrupted("A file head version is missing".into()))
}

/// Order a file's heads: the shown version first.
pub(in crate::core) fn ordered_heads(
    tx: &impl TxRead,
    heads: &[VersionId],
) -> Result<Vec<StoredVersion>> {
    let versions = heads
        .iter()
        .map(|id| load_version(tx, id))
        .collect::<Result<Vec<_>>>()?;
    if versions.len() <= 1 {
        return Ok(versions);
    }
    let candidates: Vec<Candidate> = versions
        .iter()
        .map(|version| selection_candidate(tx, version))
        .collect::<Result<_>>()?;
    let Some((winner, others)) = select_current(&candidates, &TxCausal(tx)) else {
        return Ok(Vec::new());
    };
    let mut ordered = Vec::with_capacity(versions.len());
    ordered.push(versions[winner].clone());
    for index in others {
        ordered.push(versions[index].clone());
    }
    Ok(ordered)
}

/// The shown version and path of a file with these heads: [`present`] over the
/// applied index.
pub(in crate::core) fn materialize(
    tx: &impl TxRead,
    heads: &[VersionId],
) -> Result<(StoredVersion, String)> {
    materialize_with_compacted(tx, heads, None)
}

fn materialize_with_compacted(
    tx: &impl TxRead,
    heads: &[VersionId],
    extra_compacted: Option<&BTreeSet<VersionId>>,
) -> Result<(StoredVersion, String)> {
    let versions = heads
        .iter()
        .map(|id| load_version(tx, id))
        .collect::<Result<Vec<_>>>()?;
    let first = versions
        .first()
        .ok_or_else(|| Error::Corrupted("A file has no heads".into()))?;
    if versions.len() == 1 {
        return Ok((first.clone(), first.record.path.clone()));
    }
    let candidates = versions
        .iter()
        .map(|version| selection_candidate(tx, version))
        .collect::<Result<Vec<_>>>()?;
    let records: Vec<&VersionRecord> = versions.iter().map(|version| &version.record).collect();
    let file = first.record.file;
    let anchor = crate::core::storage::anchor_archive::head_header(tx)?.map(|head| head.hash);
    let ancestor = |id: &VersionId| {
        if extra_compacted.is_some_and(|set| set.contains(id)) {
            return Ok(None);
        }
        if let Some(anchor) = anchor
            && crate::core::storage::anchor_archive::compacted_version(tx, anchor, *id)?
        {
            return Ok(None);
        }
        let version = tx
            .version(id)?
            .ok_or_else(|| Error::Corrupted("A version ancestor is missing".into()))?;
        if version.record.file != file {
            return Ok(None);
        }
        let time_ms = candidate(tx, &version)?.time_ms;
        Ok(Some(Ancestor {
            parents: version.record.parents,
            time_ms,
        }))
    };
    let load = |id: &VersionId| Ok(load_version(tx, id)?.record);
    let shown = present(&candidates, &records, &TxCausal(tx), ancestor, load)?
        .ok_or_else(|| Error::Corrupted("A file has no heads".into()))?;
    Ok((
        versions[shown.content].clone(),
        versions[shown.path].record.path.clone(),
    ))
}

/// Prove a parent-DAG relationship while replay may still be missing older
/// inputs. Missing nodes cannot prove ancestry; finding the target can stop
/// immediately without requiring its own earlier history.
fn has_ancestor(
    tx: &impl TxRead,
    descendant: VersionId,
    ancestor: VersionId,
    graph: &mut BTreeMap<VersionId, Option<Vec<VersionId>>>,
) -> Result<bool> {
    input_has_ancestor(
        descendant,
        ancestor,
        &mut |id| Ok(tx.version(id)?.map(|version| version.record.parents)),
        graph,
    )
}

/// Shared parent-DAG traversal for native projections and authenticated cut views.
pub(in crate::core) fn input_has_ancestor(
    descendant: VersionId,
    ancestor: VersionId,
    lookup: &mut impl FnMut(&VersionId) -> Result<Option<Vec<VersionId>>>,
    graph: &mut BTreeMap<VersionId, Option<Vec<VersionId>>>,
) -> Result<bool> {
    let mut pending = vec![descendant];
    let mut visited = BTreeSet::new();
    while let Some(id) = pending.pop() {
        if id == ancestor {
            return Ok(true);
        }
        if !visited.insert(id) {
            continue;
        }
        let parents = match graph.entry(id) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(lookup(&id)?),
        };
        if let Some(parents) = parents {
            if parents.contains(&ancestor) {
                return Ok(true);
            }
            pending.extend(parents.iter().copied());
        }
    }
    Ok(false)
}

/// Check compatibility with the currently selected namespace and class.
/// A tombstone retains its namespace but has no independent directory class.
pub(in crate::core) fn type_conflict(tx: &impl TxRead, record: &VersionRecord) -> Result<bool> {
    type_conflict_with_parents(tx, record, &record.parents)
}

fn type_conflict_with_parents(
    tx: &impl TxRead,
    record: &VersionRecord,
    parents: &[VersionId],
) -> Result<bool> {
    if let Some(state) = tx.file_state(&record.file)? {
        let current = load_version(tx, &state.current)?;
        if current.record.identity != record.identity {
            return Ok(true);
        }
    }
    let directory = record.body.entry_kind() == super::EntryKind::Directory;
    if tx
        .file_state(&record.file)?
        .is_some_and(|state| state.directory != directory)
    {
        return Ok(true);
    }
    let head_anchor = crate::core::storage::anchor_archive::head_header(tx)?.map(|h| h.hash);
    for id in parents {
        if let Some(parent) = tx.version(id)? {
            if parent.record.identity.namespace_kind != record.identity.namespace_kind
                || (parent.record.body.entry_kind() == super::EntryKind::Directory) != directory
                || (record.identity.namespace_kind == super::NamespaceKind::Object
                    && (parent.record.file != record.file
                        || parent.record.identity != record.identity))
            {
                return Ok(true);
            }
        } else if let Some(anchor) = head_anchor
            && let Some(compacted) =
                crate::core::storage::anchor_archive::compacted_version_entry(tx, anchor, *id)?
        {
            if compacted.class.namespace_kind() != record.identity.namespace_kind
                || compacted.class.is_directory() != directory
                || (record.identity.namespace_kind == super::NamespaceKind::Object
                    && compacted.file != record.file)
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Recompute a file view after restoring its authenticated source selection.
pub(in crate::core) fn refresh_file_projection(tx: &WriteTx<'_>, file: FileId) -> Result<()> {
    let Some(previous) = tx.file_state(&file)? else {
        return Ok(());
    };
    let (current, path) = materialize(tx, &previous.heads)?;
    let mut state = previous.clone();
    state.current = current.record.id;
    state.path = path;
    state.deleted = current.record.is_tombstone();
    state.time_ms = current.time_ms;
    reindex(tx, file, Some(&previous), &state)?;
    tx.put_file_state(&file, &state)
}

/// Recompute the stored view of files whose heads this locator may take out of
/// expiry, and give the files that changed. Only a unit with an earlier
/// location in a released pack can have expired, and a file with one head
/// shows it either way.
fn refresh_located(tx: &WriteTx<'_>, locator: &super::PackLocator) -> Result<Vec<FileId>> {
    use crate::core::storage::{anchor_locks, unit_index};
    let mut units = BTreeSet::new();
    for (unit, ..) in locator.located_units() {
        let mut locations = 0;
        unit_index::visit_ranges(tx, &unit, |_, _| {
            locations += 1;
            Ok(())
        })?;
        if locations > 1 && anchor_locks::has_released_location(tx, &unit)? {
            units.insert(unit);
        }
    }
    refresh_units(tx, units)
}

/// Recompute the stored view of files with a unit in these packs, whose release
/// was recorded without a replay, and give the files that changed.
pub(in crate::core) fn refresh_released(
    tx: &WriteTx<'_>,
    packs: &[super::ObjectName],
) -> Result<Vec<FileId>> {
    let mut units = BTreeSet::new();
    for pack in packs.iter().filter_map(super::ObjectName::pack_id) {
        let Some((_, source, ordinal, true)) =
            crate::core::storage::pack_slots::publication(tx, pack)?
        else {
            continue;
        };
        let position = segment_key(&source.device, source.seq);
        let key = [position.as_slice(), &ordinal.to_be_bytes()].concat();
        let event = tx.get_sealed::<IndexEvent>(Table::IndexEvents, &key)?;
        // The units of a pack without its locator are unknown here. Recording
        // the release must not fail for that; the next replay shows its files.
        let Some(IndexRecord::PackLocator(locator)) = event.map(|event| event.record) else {
            continue;
        };
        units.extend(locator.located_units().map(|(unit, ..)| unit));
    }
    refresh_units(tx, units)
}

/// Recompute the stored view of contended files whose versions use `units`.
fn refresh_units(tx: &WriteTx<'_>, units: BTreeSet<[u8; 32]>) -> Result<Vec<FileId>> {
    let mut versions = BTreeSet::new();
    for unit in units {
        crate::core::storage::reference_store::unit_has_shared_version(tx, &unit, |version| {
            versions.insert(version);
            Ok(false)
        })?;
    }
    let mut files = BTreeSet::new();
    for version in versions {
        files.extend(tx.version(&version)?.map(|stored| stored.record.file));
    }
    let mut changed = Vec::new();
    for file in files {
        let Some(state) = tx.file_state(&file)?.filter(|state| state.heads.len() > 1) else {
            continue;
        };
        let (current, path) = materialize(tx, &state.heads)?;
        if current.record.id != state.current || path != state.path {
            refresh_file_projection(tx, file)?;
            changed.push(file);
        }
    }
    Ok(changed)
}

/// Apply one version; returns whether it was new and accepted.
pub(in crate::core) fn apply_version(tx: &WriteTx<'_>, stored: StoredVersion) -> Result<bool> {
    Ok(apply_version_outcome(tx, stored, false)?.0)
}

fn apply_version_outcome(
    tx: &WriteTx<'_>,
    stored: StoredVersion,
    reuse_pool: bool,
) -> Result<(bool, bool)> {
    apply_version_outcome_inner(tx, stored, reuse_pool, true, false)
}

fn apply_version_outcome_inner(
    tx: &WriteTx<'_>,
    stored: StoredVersion,
    reuse_pool: bool,
    retained_already: bool,
    original_validated: bool,
) -> Result<(bool, bool)> {
    if !original_validated {
        stored.validate_original()?;
    }
    let record = &stored.record;
    if let Some(previous) = tx.version(&record.id)? {
        if !retained_already {
            tx.retain_version_input_validated(&stored)?;
        }
        let changed =
            crate::core::storage::version_order::observe_duplicate(tx, &previous, &stored)?;
        if changed {
            refresh_file_projection(tx, record.file)?;
        } else if reuse_pool && previous == stored {
            crate::core::storage::entry_store::compact_signed_current(tx, &stored)?;
        }
        return Ok((false, changed));
    }
    record.validate()?;
    if type_conflict_with_parents(tx, record, &record.parents)? {
        if !retained_already {
            tx.retain_version_input_validated(&stored)?;
        }
        return Ok((false, false));
    }
    let file = record.file;
    if tx.file_state(&file)?.is_none() {
        let state = FileState {
            namespace_kind: record.identity.namespace_kind,
            heads: vec![record.id],
            current: record.id,
            path: record.path.clone(),
            deleted: record.is_tombstone(),
            time_ms: stored.time_ms,
            directory: record.body.entry_kind() == super::EntryKind::Directory,
        };
        reindex(tx, file, None, &state)?;
        tx.put_new_current_version(&stored, &state, true)?;
        return Ok((true, true));
    }
    tx.put_version_validated(&stored)?;
    let added = project_retained_version(tx, stored, reuse_pool, None)?;
    Ok((added, added))
}

fn project_retained_version(
    tx: &WriteTx<'_>,
    stored: StoredVersion,
    reuse_pool: bool,
    extra_compacted: Option<&BTreeSet<VersionId>>,
) -> Result<bool> {
    let record = &stored.record;
    let file = record.file;
    let previous = tx.file_state(&file)?;
    let mut graph = BTreeMap::from([(record.id, Some(record.parents.clone()))]);
    let mut heads = Vec::new();
    let mut superseded = false;
    if let Some(previous) = &previous {
        for &head in &previous.heads {
            if has_ancestor(tx, record.id, head, &mut graph)? {
                continue;
            }
            superseded |= has_ancestor(tx, head, record.id, &mut graph)?;
            heads.push(head);
        }
    }
    if !superseded {
        heads.push(record.id);
    }
    heads.sort();
    heads.dedup();
    let (current, path) = if heads.len() == 1 && heads[0] == record.id {
        (stored.clone(), record.path.clone())
    } else {
        materialize_with_compacted(tx, &heads, extra_compacted)?
    };
    let state = FileState {
        namespace_kind: current.record.identity.namespace_kind,
        heads,
        current: current.record.id,
        path,
        deleted: current.record.is_tombstone(),
        time_ms: current.time_ms,
        directory: previous.as_ref().map_or_else(
            || record.body.entry_kind() == super::EntryKind::Directory,
            |previous| previous.directory,
        ),
    };
    reindex(tx, file, previous.as_ref(), &state)?;
    tx.put_file_state_with_pool(&file, &state, reuse_pool)?;
    Ok(true)
}

fn reindex(
    tx: &WriteTx<'_>,
    file: FileId,
    previous: Option<&FileState>,
    next: &FileState,
) -> Result<()> {
    let previous = previous.filter(|state| state.namespace_kind == super::NamespaceKind::Path);
    if next.namespace_kind == super::NamespaceKind::Object {
        if let Some(previous) = previous {
            if previous.deleted {
                if !previous.directory {
                    namespace_index::remove_trash(tx, file)?;
                }
            } else {
                namespace_index::remove_live(tx, &previous.path, file, previous.directory)?;
            }
        }
        return Ok(());
    }
    if let Some(previous) = previous {
        if previous.path == next.path && previous.deleted == next.deleted {
            if next.deleted && !next.directory {
                namespace_index::add_trash(tx, file, &next.path, next.time_ms)?;
            }
            return Ok(());
        }
        if previous.deleted {
            if !previous.directory {
                namespace_index::remove_trash(tx, file)?;
            }
        } else {
            namespace_index::remove_live(tx, &previous.path, file, previous.directory)?;
        }
    }
    if next.deleted {
        if next.directory {
            Ok(())
        } else {
            namespace_index::add_trash(tx, file, &next.path, next.time_ms)
        }
    } else {
        namespace_index::add_live(tx, &next.path, file, next.directory)
    }
}

/// Decide whether a decoded segment can be accepted now.
pub(in crate::core) fn precheck(
    tx: &impl TxRead,
    segment: &Segment,
    hash: &[u8; 32],
    vault_id: &VaultId,
    _membership: &MembershipView,
) -> Result<Option<ImportOutcome>> {
    if segment.vault_id != *vault_id {
        return Ok(Some(ImportOutcome::Rejected(
            "segment of another vault".into(),
        )));
    }
    let seen = tx.frontier(&segment.device)?;
    let seen_seq = seen.map_or(0, |entry| entry.seq);
    if segment.seq <= seen_seq {
        let known = tx.segment_hash(&segment.device, segment.seq)?;
        return Ok(Some(if known == Some(*hash) {
            ImportOutcome::Duplicate
        } else {
            ImportOutcome::Rejected("segment conflicts with an accepted chain".into())
        }));
    }
    if segment.seq > seen_seq + 1 {
        return Ok(Some(ImportOutcome::Deferred {
            missing: vec![(segment.device, seen_seq + 1)],
        }));
    }
    if segment.prev != seen.map(|entry| entry.hash) {
        return Ok(Some(ImportOutcome::Rejected(
            "segment breaks its device chain".into(),
        )));
    }
    // Unknown authors may carry a recovery proof or a concurrent revocation.
    // Their bytes are archived without effects; authority replay decides them.
    // Key possession alone never authorizes a Member record.
    // Batch parts are consecutive in their author's chain and share one record class.
    let previous_meta = if segment.seq > 1 {
        tx.segment_meta(&segment.device, segment.seq - 1)?
    } else {
        None
    };
    let open_batch = previous_meta
        .as_ref()
        .and_then(|meta| meta.batch)
        .filter(|batch| batch.part < batch.of);
    let continues = match (open_batch, segment.batch) {
        (None, None) => true,
        (None, Some(batch)) => batch.part == 1,
        (Some(_), None) => false,
        (Some(open), Some(batch)) => {
            open.of == batch.of
                && open.part + 1 == batch.part
                && previous_meta.as_ref().is_some_and(|meta| {
                    crate::core::storage::source_clocks::carries_authority(
                        tx,
                        SegmentRef {
                            device: segment.device,
                            seq: segment.seq - 1,
                            hash: meta.hash,
                        },
                    )
                    .ok()
                        == Some(super::authority::carries_authority(segment))
                })
        }
    };
    if !continues {
        return Ok(Some(ImportOutcome::Rejected(
            "segment batch is malformed".into(),
        )));
    }
    let mut missing = Vec::new();
    let mut unknown = Vec::new();
    let mut devices = std::collections::BTreeSet::new();
    for dep in &segment.causality.listed {
        if dep.device == segment.device || !devices.insert(dep.device) || dep.seq == 0 {
            return Ok(Some(ImportOutcome::Rejected(
                "segment dependencies are malformed".into(),
            )));
        }
        let applied = tx
            .frontier(&dep.device)?
            .map_or(0, |entry| entry.applied_seq);
        if applied < dep.seq {
            let bootstrap = tx.get_plain::<Vec<u8>>(
                Table::BootstrapSources,
                &segment_key(&dep.device, dep.seq),
            )?;
            if bootstrap.is_some_and(|b| super::segment::segment_hash(&b) == dep.hash) {
                continue;
            }
            missing.push((dep.device, dep.seq));
            continue;
        }
        let known = tx.segment_hash(&dep.device, dep.seq)?;
        if known != Some(dep.hash) {
            unknown.push(*dep);
        }
    }
    if !unknown.is_empty()
        && !matches!(
            crate::core::storage::anchor_archive::covers_anchored_positions(tx, &unknown),
            Ok(true)
        )
    {
        return Ok(Some(ImportOutcome::Rejected(
            "segment depends on a different chain".into(),
        )));
    }
    if !missing.is_empty() {
        // A sparse proof holds some positions without applying their pasts.
        // A listed position inside the authenticated past of a held listed
        // position, or of the author's predecessor, needs nothing more.
        let mut held: Vec<SegmentRef> = segment
            .causality
            .listed
            .iter()
            .filter(|dep| !missing.contains(&(dep.device, dep.seq)))
            .copied()
            .collect();
        if let (Some(prev), true) = (segment.prev, segment.seq > 1) {
            held.push(SegmentRef {
                device: segment.device,
                seq: segment.seq - 1,
                hash: prev,
            });
        }
        let mut covered = Vec::new();
        for position in held {
            if let Ok(past) = crate::core::storage::source_clocks::read(tx, position) {
                covered.push(past);
            }
        }
        let listed = &segment.causality.listed;
        let mut still = Vec::new();
        for (device, seq) in missing {
            let dep = listed
                .iter()
                .find(|dep| dep.device == device && dep.seq == seq)
                .copied()
                .ok_or_else(|| Error::Corrupted("Missing listed position vanished".into()))?;
            if !covered
                .iter()
                .any(|past| matches!(super::causality::covers(past, dep), Ok(true)))
            {
                still.push((device, seq));
            }
        }
        if !still.is_empty() {
            return Ok(Some(ImportOutcome::Deferred { missing: still }));
        }
    }
    match crate::core::storage::source_clocks::verify_signed(tx, segment, *hash) {
        Ok(()) => Ok(None),
        Err(Error::Corrupted(reason)) => Ok(Some(ImportOutcome::Rejected(format!(
            "signed author list is incomplete or inconsistent: {reason}"
        )))),
        Err(error) => Err(error),
    }
}

/// Non-version records retained for complete snapshot replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::core) struct IndexEvent {
    pub(in crate::core) record: IndexRecord,
    pub(in crate::core) record_body: HashedBytes,
    pub(in crate::core) device: DeviceId,
    pub(in crate::core) seq: u64,
    pub(in crate::core) time_ms: u64,
    pub(in crate::core) ordinal: u32,
}

impl serde::Serialize for IndexEvent {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.validate_original()
            .map_err(serde::ser::Error::custom)?;
        #[derive(serde::Serialize)]
        struct Fields<'a> {
            record_body: &'a HashedBytes,
            device: DeviceId,
            seq: u64,
            time_ms: u64,
            ordinal: u32,
        }
        serde::Serialize::serialize(
            &Fields {
                record_body: &self.record_body,
                device: self.device,
                seq: self.seq,
                time_ms: self.time_ms,
                ordinal: self.ordinal,
            },
            serializer,
        )
    }
}

impl<'de> serde::Deserialize<'de> for IndexEvent {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        struct Fields {
            record_body: HashedBytes,
            device: DeviceId,
            seq: u64,
            time_ms: u64,
            ordinal: u32,
        }
        let fields = <Fields as serde::Deserialize>::deserialize(deserializer)?;
        let record = super::decode_record_body(&fields.record_body, fields.device)
            .map_err(serde::de::Error::custom)?;
        let value = Self {
            record,
            record_body: fields.record_body,
            device: fields.device,
            seq: fields.seq,
            time_ms: fields.time_ms,
            ordinal: fields.ordinal,
        };
        value
            .validate_original()
            .map_err(serde::de::Error::custom)?;
        Ok(value)
    }
}
impl IndexEvent {
    pub(in crate::core) fn validate_original(&self) -> Result<()> {
        if matches!(self.record, IndexRecord::Version(_)) {
            return Err(Error::Corrupted(
                "Version in non-version replay event".into(),
            ));
        }
        super::validate_record_body(&self.record_body, &self.record, self.device)
    }

    pub(in crate::core) fn key(&self) -> Vec<u8> {
        let mut key = segment_key(&self.device, self.seq).to_vec();
        key.extend_from_slice(&self.ordinal.to_be_bytes());
        key
    }
}

/// What an accepted segment changed.
#[derive(Default)]
pub(in crate::core) struct AcceptEffects {
    pub(in crate::core) changed_files: Vec<FileId>,
    pub(in crate::core) identity_replay_required: bool,
    pub(in crate::core) members_changed: bool,
    pub(in crate::core) authority_changed: bool,
    pub(in crate::core) retirement_targets: BTreeSet<VersionId>,
}

/// Whether an original can use the current view or needs rooted replay.
pub(in crate::core) enum IdentityAdmission {
    Apply,
    Retain,
    Replay,
}

pub(in crate::core) fn identity_admission(
    tx: &impl TxRead,
    stored: &StoredVersion,
) -> Result<IdentityAdmission> {
    use super::NamespaceKind;
    let record = &stored.record;
    let previous = tx.file_state(&record.file)?;
    let mut has_other_input = false;
    if let Some(state) = &previous {
        let current = load_version(tx, &state.current)?;
        if current.record.identity.object_key != record.identity.object_key {
            return Err(Error::Corrupted("Object identity hash collision".into()));
        }
    } else {
        for input in crate::core::storage::entry_store::file_inputs(tx, &record.file)? {
            if input.record.identity.object_key != record.identity.object_key {
                return Err(Error::Corrupted("Object identity hash collision".into()));
            }
            if input.record.id != record.id {
                has_other_input = true;
            }
        }
    }
    if let Some(active) = tx.version(&record.id)? {
        return Ok(
            if record.parents.is_empty() && stored.time_ms < active.time_ms {
                IdentityAdmission::Replay
            } else {
                IdentityAdmission::Apply
            },
        );
    }
    if record.parents.is_empty() {
        if record.is_tombstone() {
            return Ok(IdentityAdmission::Retain);
        }
        if previous.is_some() || has_other_input {
            return Ok(IdentityAdmission::Replay);
        }
    } else {
        let head_anchor = crate::core::storage::anchor_archive::head_header(tx)?.map(|h| h.hash);
        let Some(state) = previous else {
            // If all pre-base versions of this file were compacted at `head_anchor`,
            // a suffix version citing a same-file compacted parent with matching
            // (namespace_kind, entry_kind) must trigger identity replay rather than
            // being swallowed as `Retain`.
            let is_dir = record.entry_kind() == super::EntryKind::Directory;
            if let Some(anchor) = head_anchor {
                let mut own_compacted = false;
                let mut valid = true;
                for id in &record.parents {
                    if let Some(compacted) =
                        crate::core::storage::anchor_archive::compacted_version_entry(
                            tx, anchor, *id,
                        )?
                    {
                        if compacted.class.namespace_kind() != record.identity.namespace_kind
                            || compacted.class.is_directory() != is_dir
                            || (record.identity.namespace_kind == NamespaceKind::Object
                                && compacted.file != record.file)
                        {
                            valid = false;
                            break;
                        }
                        own_compacted |= compacted.file == record.file;
                    } else if let Some(parent) = tx.version(id)? {
                        let Some(parent_state) = tx.file_state(&parent.record.file)? else {
                            valid = false;
                            break;
                        };
                        if parent.record.identity.namespace_kind != record.identity.namespace_kind
                            || parent_state.directory != is_dir
                            || (record.identity.namespace_kind == NamespaceKind::Object
                                && parent.record.file != record.file)
                        {
                            valid = false;
                            break;
                        }
                    } else {
                        valid = false;
                        break;
                    }
                }
                if valid && own_compacted {
                    return Ok(IdentityAdmission::Replay);
                }
            }
            return Ok(IdentityAdmission::Retain);
        };
        if state.namespace_kind != record.identity.namespace_kind
            || state.directory != (record.entry_kind() == super::EntryKind::Directory)
        {
            return Ok(IdentityAdmission::Retain);
        }
        let mut own_parent = false;
        for id in &record.parents {
            if let Some(parent) = tx.version(id)? {
                let Some(parent_state) = tx.file_state(&parent.record.file)? else {
                    return Ok(IdentityAdmission::Retain);
                };
                if parent.record.identity.namespace_kind != record.identity.namespace_kind
                    || parent_state.directory != state.directory
                    || (record.identity.namespace_kind == NamespaceKind::Object
                        && parent.record.file != record.file)
                {
                    return Ok(IdentityAdmission::Retain);
                }
                own_parent |= parent.record.file == record.file;
            } else if let Some(anchor) = head_anchor
                && let Some(compacted) =
                    crate::core::storage::anchor_archive::compacted_version_entry(tx, anchor, *id)?
            {
                if compacted.class.namespace_kind() != record.identity.namespace_kind
                    || compacted.class.is_directory() != state.directory
                    || (record.identity.namespace_kind == NamespaceKind::Object
                        && compacted.file != record.file)
                {
                    return Ok(IdentityAdmission::Retain);
                }
                own_parent |= compacted.file == record.file;
            } else {
                return Ok(IdentityAdmission::Retain);
            }
        }
        if !own_parent {
            return Ok(IdentityAdmission::Retain);
        }
    }
    let mut end = record.id.0.to_vec();
    end.extend_from_slice(&[0xff; 33]);
    Ok(
        if tx
            .range_raw(Table::VersionChildren, &record.id.0, Some(&end), 1)?
            .is_empty()
        {
            IdentityAdmission::Apply
        } else {
            IdentityAdmission::Replay
        },
    )
}

/// An unsigned competing creation must be sealed before authoritative replay.
pub(in crate::core) fn apply_local_version(
    tx: &WriteTx<'_>,
    stored: StoredVersion,
    effects: &mut AcceptEffects,
) -> Result<bool> {
    tx.retain_version_input(&stored)?;
    match identity_admission(tx, &stored)? {
        IdentityAdmission::Apply => apply_version(tx, stored),
        IdentityAdmission::Retain => Ok(false),
        IdentityAdmission::Replay => {
            effects.identity_replay_required = true;
            Ok(false)
        }
    }
}

/// Retain a complete original and apply it under the independently verified view.
#[cfg(test)]
pub(in crate::core) fn apply_original_version(
    tx: &WriteTx<'_>,
    stored: StoredVersion,
    membership: &MembershipView,
    effects: &mut AcceptEffects,
) -> Result<Option<VersionId>> {
    apply_original_version_inner(tx, stored, membership, effects, false)
}

fn apply_original_version_inner(
    tx: &WriteTx<'_>,
    stored: StoredVersion,
    membership: &MembershipView,
    effects: &mut AcceptEffects,
    original_validated: bool,
) -> Result<Option<VersionId>> {
    // The signed carrier stays in the log. Rejected file inputs must not
    // create retained child edges or affect selection of a version source.
    if membership.is_read_only(&stored.device) {
        return Ok(None);
    }
    if !original_validated {
        stored.validate_original()?;
    }
    if !tx
        .frontier(&stored.device)?
        .is_some_and(|frontier| stored.seq <= frontier.applied_seq)
        || !membership.can_write_at(&stored.device, stored.seq)
    {
        tx.retain_version_input_validated(&stored)?;
        return Ok(None);
    }
    match identity_admission(tx, &stored)? {
        IdentityAdmission::Retain => {
            tx.retain_version_input_validated(&stored)?;
            return Ok(None);
        }
        IdentityAdmission::Replay => {
            tx.retain_version_input_validated(&stored)?;
            effects.identity_replay_required = true;
            return Ok(None);
        }
        IdentityAdmission::Apply => {}
    }
    let id = stored.record.id;
    let file = stored.record.file;
    effects.retirement_targets.insert(id);
    effects
        .retirement_targets
        .extend(stored.record.parents.iter().copied());
    let (_, changed) = apply_version_outcome_inner(tx, stored, true, false, true)?;
    if changed {
        effects.changed_files.push(file);
    }
    Ok(Some(id))
}

/// The private generation holds a frozen verified membership/source view.
/// Type/head discovery keeps its current semantics while retention effects use
/// the separate durable parent/unit worker.
pub(in crate::core) fn checkpoint_version_selected(
    tx: &WriteTx<'_>,
    stored: &StoredVersion,
    membership: &MembershipView,
) -> Result<bool> {
    Ok(tx
        .frontier(&stored.device)?
        .is_some_and(|f| stored.seq <= f.applied_seq)
        && membership.can_write_at(&stored.device, stored.seq)
        && !type_conflict(tx, &stored.record)?)
}

pub(in crate::core) fn apply_prepared_original_version_with_compacted(
    prepared: crate::core::storage::entry_store::retention::Prepared<'_, '_>,
    extra_compacted: Option<&BTreeSet<VersionId>>,
    effects: &mut AcceptEffects,
) -> Result<Option<VersionId>> {
    let (tx, stored, selected, was_active) = prepared.into_parts();
    if !selected {
        return Ok(None);
    }
    let id = stored.record.id;
    let file = stored.record.file;
    effects.retirement_targets.insert(id);
    effects
        .retirement_targets
        .extend(stored.record.parents.iter().copied());
    if !was_active && project_retained_version(tx, stored, false, extra_compacted)? {
        effects.changed_files.push(file);
    }
    Ok(Some(id))
}

/// Store a prechecked segment and apply its records (or its whole batch).
pub(in crate::core) fn accept<K: std::ops::Deref<Target = [u8; 32]>>(
    tx: &WriteTx<'_>,
    bytes: &[u8],
    segment: &Segment,
    hash: [u8; 32],
    index_keys: &BTreeMap<KeyEpoch, K>,
    membership: &mut MembershipView,
) -> Result<AcceptEffects> {
    accept_with_parts(tx, bytes, segment, hash, index_keys, membership, None)
}

/// Like [`accept`], optionally reusing already-decoded earlier parts of a
/// locally constructed multi-part batch so they are not re-read and decrypted.
pub(in crate::core) fn accept_with_parts<K: std::ops::Deref<Target = [u8; 32]>>(
    tx: &WriteTx<'_>,
    bytes: &[u8],
    segment: &Segment,
    hash: [u8; 32],
    index_keys: &BTreeMap<KeyEpoch, K>,
    membership: &mut MembershipView,
    earlier_parts: Option<&[Segment]>,
) -> Result<AcceptEffects> {
    let policy_admission = crate::core::storage::policy_order::begin_admission(tx)?;
    let header = super::segment::verify_signature(bytes)?;
    if segment.format != header.format
        || segment.device != header.device
        || segment.seq != header.seq
        || segment.epoch != header.epoch
    {
        return Err(Error::Corrupted(
            "Accepted segment header projection mismatch".into(),
        ));
    }
    if membership.genesis_epoch.is_none() && segment.causality.base != super::SourceBase::Genesis {
        return Err(Error::Corrupted("Missing anchored vault genesis".into()));
    }
    segment.validate_record_bodies()?;
    crate::core::storage::finality::validate_active_records(tx, segment)?;
    crate::core::storage::source_clocks::record(tx, segment, hash)?;
    if segment
        .records
        .iter()
        .any(|record| matches!(record, IndexRecord::MemberDormant(_)))
    {
        // The segment is not stored yet: compute its past instead of reading it.
        let (past, _) = crate::core::storage::source_clocks::complete(tx, segment, hash)?;
        super::finality::validate_dormancy_records(segment, &past)?;
    }
    let key = segment_key(&segment.device, segment.seq);
    tx.put_plain(Table::Segments, &key, &bytes.to_vec())?;
    tx.put_plain(
        Table::SegmentMeta,
        &key,
        &SegmentMeta {
            format: segment.format,
            epoch: segment.epoch,
            prev: segment.prev,
            hash,
            len: bytes.len() as u64,
            time_ms: segment.time_ms,
            deps: segment.causality.listed.clone(),
            batch: segment.batch,
        },
    )?;
    let previous = tx.frontier(&segment.device)?;
    let previous_applied = previous.map_or(0, |entry| entry.applied_seq);
    let total_bytes = match previous {
        Some(entry) if entry.total_bytes == 0 => 0,
        _ => previous
            .map_or(0, |entry| entry.total_bytes)
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| Error::Corrupted("Accepted segment byte total overflow".into()))?,
    };
    let complete = segment.batch.is_none_or(|batch| batch.part == batch.of);
    tx.put_frontier(
        &segment.device,
        &FrontierEntry {
            seq: segment.seq,
            hash,
            applied_seq: if complete {
                segment.seq
            } else {
                previous_applied
            },
            total_bytes,
        },
    )?;
    if segment
        .records
        .iter()
        .any(|record| matches!(record, IndexRecord::Version(_)))
    {
        crate::core::storage::entry_sources::retain(
            tx,
            SegmentRef {
                device: segment.device,
                seq: segment.seq,
                hash,
            },
            header.epoch,
        )?;
    }
    let mut effects = AcceptEffects::default();
    if !complete {
        policy_admission.complete()?;
        return Ok(effects);
    }
    let mut decoded_parts = Vec::new();
    let atomic_parts: Vec<&Segment> = if let Some(batch) = segment.batch {
        if let Some(predecoded) = earlier_parts
            && predecoded.len() == usize::try_from(batch.part - 1).unwrap_or(usize::MAX)
        {
            predecoded.iter().chain(std::iter::once(segment)).collect()
        } else {
            // Each part resolves through the pages of the parts before it.
            let mut earlier = super::manifest::PageMap::default();
            for part in 1..batch.part {
                let seq = segment.seq - u64::from(batch.part - part);
                let stored = tx
                    .get_plain::<Vec<u8>>(Table::Segments, &segment_key(&segment.device, seq))?
                    .ok_or_else(|| Error::Corrupted("A batch part is missing".into()))?;
                let header = super::segment::peek_header(&stored)?;
                let index_key = index_keys
                    .get(&header.epoch)
                    .ok_or_else(|| Error::Corrupted("Unknown batch epoch".into()))?;
                let decoded = decode_index_segment(
                    &stored,
                    index_key,
                    tx.crypto().object_identity_key(),
                    &super::manifest::Layered(
                        &earlier,
                        &crate::core::storage::manifest_pages::TxPublishedPages(tx),
                    ),
                )?;
                for record in &decoded.records {
                    if let IndexRecord::Manifest(page) = record {
                        earlier.0.insert(page.digest()?, page.clone());
                    }
                }
                decoded_parts.push(decoded);
            }
            decoded_parts
                .iter()
                .chain(std::iter::once(segment))
                .collect()
        }
    } else {
        vec![segment]
    };
    let batch_carries_authority = super::authority::carries_authority(segment);
    if atomic_parts
        .iter()
        .any(|part| super::authority::carries_authority(part) != batch_carries_authority)
    {
        return Err(Error::Corrupted(
            "Atomic batch mixes ordinary and authority segments".into(),
        ));
    }
    if batch_carries_authority {
        for part in &atomic_parts {
            let original = tx
                .get_plain::<Vec<u8>>(Table::Segments, &segment_key(&part.device, part.seq))?
                .ok_or_else(|| Error::Corrupted("Permission atomic original is missing".into()))?;
            crate::core::storage::authority_archive::record(tx, &original, part)?;
        }
        if let Some(frozen) = crate::core::storage::finality::archived_rebuild(tx, index_keys)? {
            *membership = frozen;
        }
    }
    super::pack_publication::admit_batch(tx, &atomic_parts, membership)?;
    for part in atomic_parts {
        apply_records_inner(tx, part, membership, &mut effects, true)?;
        for record in &part.records {
            if let IndexRecord::PackLocator(locator) = record
                && crate::core::storage::anchor_locks::any_released(tx)?
            {
                effects.changed_files.extend(refresh_located(tx, locator)?);
            }
        }
    }
    policy_admission.complete()?;
    Ok(effects)
}

#[cfg(all(test, feature = "work-metrics"))]
pub(in crate::core) fn apply_records(
    tx: &WriteTx<'_>,
    segment: &Segment,
    membership: &mut MembershipView,
    effects: &mut AcceptEffects,
) -> Result<()> {
    super::pack_publication::admit_batch(tx, &[segment], membership)?;
    apply_records_inner(tx, segment, membership, effects, false)
}
fn apply_records_inner(
    tx: &WriteTx<'_>,
    segment: &Segment,
    membership: &mut MembershipView,
    effects: &mut AcceptEffects,
    bodies_validated: bool,
) -> Result<()> {
    let policy_admission = crate::core::storage::policy_order::begin_admission(tx)?;
    if !crate::core::wire::has_segment_decoder(segment.format) {
        return Err(Error::Corrupted("Invalid replay segment format".into()));
    }
    if !bodies_validated {
        segment.validate_record_bodies()?;
    }
    let mut carried = Vec::new();
    let mut past = None;
    for (ordinal, record) in segment.records.iter().enumerate() {
        let record_body = segment.record_body(ordinal)?;
        let IndexRecord::Version(version) = record else {
            let event = IndexEvent {
                record: record.clone(),
                record_body: record_body.clone(),
                device: segment.device,
                seq: segment.seq,
                ordinal: ordinal as u32,
                time_ms: segment.record_commit(ordinal)?.commit_time_ms,
            };
            if past.is_none() {
                past = Some(crate::core::storage::source_clocks::at(
                    tx,
                    segment.device,
                    segment.seq,
                )?);
            }
            apply_original_control(
                tx,
                &super::causal_source::CausalSource::from_segment(
                    segment,
                    past.as_deref().unwrap_or_default(),
                ),
                &event,
                membership,
                effects,
            )?;
            continue;
        };
        let stored = StoredVersion {
            epoch: segment.epoch,
            record: version.clone(),
            device: segment.device,
            seq: segment.seq,
            ordinal: ordinal as u32,
            time_ms: segment.record_commit(ordinal)?.commit_time_ms,
            original_record_body: record_body.clone(),
        };
        if let Some(id) = apply_original_version_inner(tx, stored, membership, effects, true)? {
            carried.push(id);
        }
    }
    if !carried.is_empty() {
        tx.put_plain(
            Table::SegVersions,
            &segment_key(&segment.device, segment.seq),
            &carried,
        )?;
    }
    policy_admission.complete()?;
    Ok(())
}

/// Every other device's latest applied segment, for a new segment's deps.
pub(in crate::core) fn applied_deps(
    tx: &impl TxRead,
    author: &DeviceId,
) -> Result<Vec<SegmentRef>> {
    let mut deps = Vec::new();
    for (device, entry) in tx.all_frontiers()? {
        if device == *author || entry.applied_seq == 0 {
            continue;
        }
        let hash = if entry.applied_seq == entry.seq {
            entry.hash
        } else {
            tx.segment_hash(&device, entry.applied_seq)?
                .ok_or_else(|| Error::Corrupted("Applied segment hash is missing".into()))?
        };
        deps.push(SegmentRef {
            device,
            seq: entry.applied_seq,
            hash,
        });
    }
    for candidate in crate::core::storage::source_clocks::proof_frontiers(tx)? {
        if candidate.device == *author {
            continue;
        }
        if let Some(dep) = deps.iter_mut().find(|dep| dep.device == candidate.device) {
            if candidate.seq > dep.seq {
                *dep = candidate;
            }
        } else {
            deps.push(candidate);
        }
    }
    deps.sort_by_key(|dep| dep.device);
    Ok(deps)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::core::index::{ContentBody, SubtreeId, VersionBody};
    use crate::core::storage::metadata_store::MetadataStore;

    fn body(marker: u8) -> VersionBody {
        VersionBody::Content(ContentBody {
            size: 0,
            mtime_ns: i64::from(marker),
            executable: false,
            is_symlink: false,
            subtree: SubtreeId([0; 16]),
            content_type: "application/octet-stream".into(),
            attributes: Vec::new(),
            units: Vec::new(),
        })
    }

    fn version_input(
        parents: Vec<VersionId>,
        path: &str,
        marker: u8,
        time_ms: u64,
        author: u8,
    ) -> StoredVersion {
        let record =
            VersionRecord::new(FileId([7; 16]), parents, path.into(), body(marker)).unwrap();
        let device = DeviceId([author; 32]);
        let original_record_body =
            crate::core::index::encode_record_body(&IndexRecord::Version(record.clone()), device)
                .unwrap();
        StoredVersion {
            epoch: KeyEpoch::for_key(&[0; 32]),
            record,
            device,
            seq: 1,
            ordinal: 0,
            time_ms,
            original_record_body,
        }
    }

    fn version(
        tx: &WriteTx<'_>,
        parents: Vec<VersionId>,
        path: &str,
        marker: u8,
        time_ms: u64,
        author: u8,
    ) -> StoredVersion {
        let stored = version_input(parents, path, marker, time_ms, author);
        tx.put_version(&stored).unwrap();
        stored
    }

    #[test]
    fn criss_cross_bases_use_time_and_id_only_between_causally_maximal_ancestors() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = MetadataStore::create(directory.path().join("index.redb")).unwrap();
        store.unlock(&[9; 32], false).unwrap();
        for (left_time_ms, right_time_ms) in [(1000, 2000), (2000, 1000), (2000, 2000)] {
            let tx = store.write().unwrap();
            let root = version(&tx, vec![], "a", 1, 5000, 1);
            let left = version(&tx, vec![root.record.id], "left", 1, left_time_ms, 1);
            let mut right = version_input(vec![root.record.id], "right", 1, right_time_ms, 1);
            // Publication provenance does not make left an ancestor of right:
            // their version parent edges remain concurrent branches.
            right.seq = 2;
            tx.put_version(&right).unwrap();
            let base = [&left, &right]
                .into_iter()
                .max_by_key(|version| (version.time_ms, version.record.id))
                .unwrap();
            let parents = vec![left.record.id, right.record.id];
            let moved = version(&tx, parents.clone(), "final", 1, 3000, 2);
            let edited = version(&tx, parents, &base.record.path, 2, 4000, 3);
            for heads in [
                [moved.record.id, edited.record.id],
                [edited.record.id, moved.record.id],
            ] {
                let (current, path) = materialize(&tx, &heads).unwrap();
                assert_eq!(path, "final");
                assert_eq!(current.record.id, edited.record.id);
            }
        }
    }

    #[test]
    fn a_common_base_beyond_4096_ancestors_still_keeps_an_edit_at_the_moved_path() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = MetadataStore::create(directory.path().join("index.redb")).unwrap();
        store.unlock(&[9; 32], false).unwrap();
        let tx = store.write().unwrap();
        let original = version(&tx, vec![], "a", 1, 5000, 1);
        let middle = version(&tx, vec![original.record.id], "middle", 1, 1000, 2);
        let mut moved = middle.clone();
        // One transaction exercises the ancestry depth without thousands of
        // public writes, encrypted content units or filesystem flushes.
        for _ in 0..4100 {
            moved = version(&tx, vec![moved.record.id], "final", 1, 2000, 2);
        }
        let edited = version(&tx, vec![middle.record.id], "middle", 2, 3000, 3);
        for heads in [
            [moved.record.id, edited.record.id],
            [edited.record.id, moved.record.id],
        ] {
            let (current, path) = materialize(&tx, &heads).unwrap();
            assert_eq!(path, "final");
            assert_eq!(current.record.id, edited.record.id);
        }
    }

    #[test]
    fn retired_common_base_metadata_still_guides_path_and_content_merge() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = MetadataStore::create(directory.path().join("index.redb")).unwrap();
        store.unlock(&[9; 32], false).unwrap();
        let tx = store.write().unwrap();
        let original = version(&tx, vec![], "a", 1, 5000, 1);
        let middle = version(&tx, vec![original.record.id], "middle", 1, 1000, 2);
        tx.put_sealed(
            Table::RetiredVersions,
            &middle.record.id.0,
            &crate::core::index::retirement::RetiredVersion {
                effect_epoch_ms: 1,
                local_drop_epoch_ms: 2,
                store_gc_epoch_ms: 3,
            },
        )
        .unwrap();
        let moved = version(&tx, vec![middle.record.id], "final", 1, 2000, 2);
        let edited = version(&tx, vec![middle.record.id], "middle", 2, 3000, 3);
        let (current, path) = materialize(&tx, &[moved.record.id, edited.record.id]).unwrap();
        assert_eq!(path, "final");
        assert_eq!(current.record.id, edited.record.id);
    }

    #[test]
    fn missing_ancestry_cannot_silently_select_an_older_common_base() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = MetadataStore::create(directory.path().join("index.redb")).unwrap();
        store.unlock(&[9; 32], false).unwrap();
        let tx = store.write().unwrap();
        let original = version(&tx, vec![], "a", 1, 5000, 1);
        let missing = VersionId([8; 32]);
        let parents = vec![original.record.id, missing];
        let moved = version(&tx, parents.clone(), "final", 1, 2000, 2);
        let edited = version(&tx, parents, "middle", 2, 3000, 3);
        assert!(matches!(
            materialize(&tx, &[moved.record.id, edited.record.id]),
            Err(Error::Corrupted(message)) if message == "A version ancestor is missing"
        ));
        // A single head does not merge attributes or require old metadata.
        let (current, path) = materialize(&tx, &[moved.record.id]).unwrap();
        assert_eq!(current.record.id, moved.record.id);
        assert_eq!(path, "final");
    }

    #[test]
    fn a_compacted_common_base_is_ignored_whether_or_not_it_is_held() {
        use crate::core::storage::anchor_archive;
        let directory = tempfile::tempdir().unwrap();
        let mut store = MetadataStore::create(directory.path().join("index.redb")).unwrap();
        store.unlock(&[9; 32], false).unwrap();
        let tx = store.write().unwrap();
        let held = version(&tx, vec![], "a", 1, 1000, 1);
        let removed = VersionId([8; 32]);
        let anchor = [5; 32];
        tx.put_sealed(
            Table::AnchorHead,
            b"head",
            &anchor_archive::Head {
                height: 1,
                hash: anchor,
            },
        )
        .unwrap();
        for base in [held.record.id, removed] {
            anchor_archive::record_compacted_version_entry(
                &tx,
                anchor,
                crate::core::index::finality::retained_state::CompactedVersion {
                    id: base,
                    file: held.record.file,
                    class:
                        crate::core::index::finality::retained_state::CompactedEntryClass::PathFile,
                },
            )
            .unwrap();
            let moved = version(&tx, vec![base], "final", 1, 2000, 2);
            let edited = version(&tx, vec![base], "middle", 2, 3000, 3);
            // Without the base the head rule decides: the later edit, at its path.
            let (current, path) = materialize(&tx, &[moved.record.id, edited.record.id]).unwrap();
            assert_eq!(current.record.id, edited.record.id);
            assert_eq!(path, "middle");
        }
    }

    #[test]
    fn cyclic_common_ancestry_is_rejected_and_unrelated_roots_keep_the_head_rule() {
        struct CyclicAncestry<'tx, 'db> {
            tx: &'tx WriteTx<'db>,
            root: &'tx StoredVersion,
        }

        impl TxRead for CyclicAncestry<'_, '_> {
            fn crypto(&self) -> &crate::core::storage::local_crypto::LocalCrypto {
                self.tx.crypto()
            }

            fn get_raw(&self, table: Table, key: &[u8]) -> Result<Option<Vec<u8>>> {
                self.tx.get_raw(table, key)
            }

            fn row_count(&self, table: Table) -> Result<u64> {
                self.tx.row_count(table)
            }

            fn range_raw(
                &self,
                table: Table,
                start: &[u8],
                end: Option<&[u8]>,
                limit: usize,
            ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
                self.tx.range_raw(table, start, end, limit)
            }

            fn visit_raw(
                &self,
                table: Table,
                start: &[u8],
                end: Option<&[u8]>,
                visitor: impl FnMut(&[u8], &[u8]) -> Result<()>,
            ) -> Result<()> {
                self.tx.visit_raw(table, start, end, visitor)
            }

            fn last_raw(
                &self,
                table: Table,
                start: &[u8],
                end: &[u8],
            ) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
                self.tx.last_raw(table, start, end)
            }

            fn version_location_predecessor(
                &self,
                key: &[u8; 32],
            ) -> Result<Option<([u8; 32], Vec<u8>)>> {
                self.tx.version_location_predecessor(key)
            }

            fn version(&self, id: &VersionId) -> Result<Option<StoredVersion>> {
                if *id == self.root.record.id {
                    Ok(Some(self.root.clone()))
                } else {
                    self.tx.version(id)
                }
            }
        }

        let directory = tempfile::tempdir().unwrap();
        let mut store = MetadataStore::create(directory.path().join("index.redb")).unwrap();
        store.unlock(&[9; 32], false).unwrap();
        let tx = store.write().unwrap();
        let mut root = version(&tx, vec![], "a", 1, 5000, 1);
        let moved = version(&tx, vec![root.record.id], "final", 1, 2000, 2);
        let edited = version(&tx, vec![root.record.id], "middle", 2, 3000, 3);
        // Inject corrupt local metadata: valid content-addressed versions
        // cannot construct this self-cycle.
        root.record.parents.push(root.record.id);
        assert!(tx.put_version(&root).is_err());
        assert!(
            tx.put_sealed(Table::Versions, &root.record.id.0, &root)
                .is_err()
        );
        let graph = CyclicAncestry {
            tx: &tx,
            root: &root,
        };
        let result = materialize(&graph, &[moved.record.id, edited.record.id]);
        assert!(
            matches!(
                &result,
                Err(Error::Corrupted(message)) if message == "Common version ancestry contains a cycle"
            ),
            "{result:?}"
        );
        let unrelated = version(&tx, vec![], "other", 1, 4000, 4);
        let separate = version(&tx, vec![], "separate", 2, 3000, 3);
        let (current, path) = materialize(&tx, &[separate.record.id, unrelated.record.id]).unwrap();
        assert_eq!(current.record.id, unrelated.record.id);
        assert_eq!(path, "other");
    }

    #[test]
    fn indirect_ancestors_are_pruned_from_heads_using_version_parents() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = MetadataStore::create(directory.path().join("index.redb")).unwrap();
        store.unlock(&[9; 32], false).unwrap();
        let tx = store.write().unwrap();
        let original = version(&tx, vec![], "a", 1, 5000, 1);
        tx.remove_raw(
            Table::Versions,
            &crate::core::storage::entry_store::version_key(
                &original.record.file,
                &original.record.id,
            ),
        )
        .unwrap();
        tx.remove_raw(Table::VersionIndex, &original.record.id.0)
            .unwrap();
        assert!(apply_version(&tx, original.clone()).unwrap());
        // The intermediate record is already archived, while the current
        // materialized state still shows the original.
        let middle = version(&tx, vec![original.record.id], "middle", 1, 1000, 2);
        let final_version = version(&tx, vec![middle.record.id], "final", 2, 2000, 3);
        tx.remove_raw(
            Table::Versions,
            &crate::core::storage::entry_store::version_key(
                &final_version.record.file,
                &final_version.record.id,
            ),
        )
        .unwrap();
        tx.remove_raw(Table::VersionIndex, &final_version.record.id.0)
            .unwrap();
        assert!(apply_version(&tx, final_version.clone()).unwrap());
        let state = tx.file_state(&original.record.file).unwrap().unwrap();
        assert_eq!(state.heads, vec![final_version.record.id]);
        assert_eq!(state.current, final_version.record.id);
        assert_eq!(state.path, "final");
    }

    #[test]
    fn late_ancestors_do_not_become_heads_during_low_clock_descendant_replay() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = MetadataStore::create(directory.path().join("index.redb")).unwrap();
        store.unlock(&[9; 32], false).unwrap();
        let tx = store.write().unwrap();
        let original = version(&tx, vec![], "a", 1, 5000, 1);
        tx.remove_raw(
            Table::Versions,
            &crate::core::storage::entry_store::version_key(
                &original.record.file,
                &original.record.id,
            ),
        )
        .unwrap();
        tx.remove_raw(Table::VersionIndex, &original.record.id.0)
            .unwrap();
        let middle = version(&tx, vec![original.record.id], "middle", 1, 1000, 2);
        tx.remove_raw(
            Table::Versions,
            &crate::core::storage::entry_store::version_key(&middle.record.file, &middle.record.id),
        )
        .unwrap();
        tx.remove_raw(Table::VersionIndex, &middle.record.id.0)
            .unwrap();
        assert!(apply_version(&tx, middle.clone()).unwrap());
        let final_version = version(&tx, vec![middle.record.id], "final", 1, 2000, 2);
        tx.remove_raw(
            Table::Versions,
            &crate::core::storage::entry_store::version_key(
                &final_version.record.file,
                &final_version.record.id,
            ),
        )
        .unwrap();
        tx.remove_raw(Table::VersionIndex, &final_version.record.id.0)
            .unwrap();
        assert!(apply_version(&tx, final_version.clone()).unwrap());
        // The first two single-head applications do not require the missing
        // original. Its later arrival must leave only its deepest descendant.
        assert!(apply_version(&tx, original.clone()).unwrap());
        let state = tx.file_state(&original.record.file).unwrap().unwrap();
        assert_eq!(state.heads, vec![final_version.record.id]);
        assert_eq!(state.current, final_version.record.id);
        assert_eq!(state.path, "final");
        let edited = version(&tx, vec![middle.record.id], "middle", 2, 3000, 3);
        tx.remove_raw(
            Table::Versions,
            &crate::core::storage::entry_store::version_key(&edited.record.file, &edited.record.id),
        )
        .unwrap();
        tx.remove_raw(Table::VersionIndex, &edited.record.id.0)
            .unwrap();
        assert!(apply_version(&tx, edited.clone()).unwrap());
        let state = tx.file_state(&original.record.file).unwrap().unwrap();
        assert_eq!(state.heads.len(), 2);
        assert!(state.heads.contains(&final_version.record.id));
        assert!(state.heads.contains(&edited.record.id));
        assert_eq!(state.current, edited.record.id);
        assert_eq!(state.path, "final");
    }
}
