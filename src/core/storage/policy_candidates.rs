//! Due-driven retention candidates with durable per-file and policy-change cursors.

use super::metadata_store::{FileState, StoredVersion, Table, TxRead, WriteTx};
use crate::core::index::{DeviceId, FileId, VersionId, retirement as r};
use crate::core::wire::{WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;

pub(in crate::core) const CANDIDATE_INPUT_BATCH_MAX_COUNT: usize = 64;
pub(in crate::core) const CANDIDATE_FILE_BATCH_MAX_COUNT: usize = 64;
pub(in crate::core) const VERSION_PREFIX: &[u8] = b"policy-candidate-version/v1/";
pub(in crate::core) const FILE_PREFIX: &[u8] = b"policy-candidate-file/v1/";
pub(in crate::core) const DUE_PREFIX: &[u8] = b"policy-candidate-due/v1/";
pub(in crate::core) const SWEEP_KEY: &[u8] = b"policy-candidate-sweep/v1";
pub(in crate::core) const QUEUE_POSITION_KEY: &[u8] = b"policy-candidate-queue-position/v1";

type FileCursor = pb::LocalPolicyCandidateFile;
type Sweep = pb::LocalPolicyCandidateSweep;
macro_rules! codec {
    ($ty:ty) => {
        impl WireValue for $ty {
            fn encode_wire(&self) -> Result<Vec<u8>> {
                Ok(self.encode_to_vec())
            }
            fn decode_wire(bytes: &[u8]) -> Result<Self> {
                crate::core::wire::decode_message(bytes)
            }
        }
    };
}
codec!(FileCursor);
codec!(Sweep);

fn end(prefix: &[u8]) -> Vec<u8> {
    let mut end = prefix.to_vec();
    // All callers include a fixed ASCII namespace, so carry always reaches a byte.
    while end.last() == Some(&255) {
        end.pop();
    }
    if let Some(last) = end.last_mut() {
        *last += 1;
    }
    end
}
fn file_key(file: FileId) -> Vec<u8> {
    [FILE_PREFIX, file.0.as_slice()].concat()
}
fn due_key(file: FileId, deadline_epoch_ms: u64, queue_position: u64) -> Vec<u8> {
    [
        DUE_PREFIX,
        deadline_epoch_ms.to_be_bytes().as_slice(),
        queue_position.to_be_bytes().as_slice(),
        file.0.as_slice(),
    ]
    .concat()
}
fn version_prefix(file: FileId) -> Vec<u8> {
    [VERSION_PREFIX, file.0.as_slice()].concat()
}
fn version_key(version: &StoredVersion) -> Vec<u8> {
    version_key_at(version.record.file, version.time_ms, version.record.id)
}
fn version_key_at(file: FileId, time_epoch_ms: u64, version: VersionId) -> Vec<u8> {
    let mut key = version_prefix(file);
    key.extend(time_epoch_ms.to_be_bytes().map(|byte| !byte));
    key.extend(version.0.map(|byte| !byte));
    key
}
fn deadline(time_epoch_ms: u64, age_ms: u64) -> Option<u64> {
    time_epoch_ms.checked_add(age_ms)?.checked_add(1)
}
fn earlier(left: Option<u64>, right: Option<u64>) -> Option<u64> {
    match (left, right) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(value), None) | (None, Some(value)) => Some(value),
        (None, None) => None,
    }
}

fn write_file(
    tx: &WriteTx<'_>,
    file: FileId,
    old: Option<&FileCursor>,
    next: &FileCursor,
) -> Result<()> {
    if let Some(FileCursor {
        next_due_epoch_ms: Some(due),
        queue_position,
        ..
    }) = old
    {
        tx.remove_raw(Table::Settings, &due_key(file, *due, *queue_position))?;
    }
    let mut next = next.clone();
    if let Some(due) = next.next_due_epoch_ms {
        let position = tx
            .get_sealed::<u64>(Table::Settings, QUEUE_POSITION_KEY)?
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| Error::Corrupted("Policy candidate queue position overflow".into()))?;
        next.queue_position = position;
        tx.put_sealed(Table::Settings, QUEUE_POSITION_KEY, &position)?;
        tx.put_sealed(Table::Settings, &due_key(file, due, position), &())?;
    }
    tx.put_sealed(Table::Settings, &file_key(file), &next)?;
    Ok(())
}

/// Register and immediately touch a brand-new current version of a file that
/// had no prior active state. When retention keeps at least one version per
/// file and this non-deleted version is the sole candidate, `touch` would
/// immediately delete the rows `register` just wrote, so skip both writes.
pub(in crate::core) fn register_and_touch_new_current(
    tx: &WriteTx<'_>,
    version: &StoredVersion,
    state: &FileState,
) -> Result<()> {
    let file = version.record.file;
    if !state.deleted && r::policy(tx)?.min_versions_per_file > 0 {
        if tx.get_raw(Table::Settings, &file_key(file))?.is_none() {
            let prefix = version_prefix(file);
            if tx
                .range_raw_bounded(Table::Settings, &prefix, Some(&end(&prefix)), 1, 128, 64)?
                .is_empty()
            {
                return Ok(());
            }
        }
    }
    register(tx, version, None)?;
    touch(tx, file)
}

/// Register only an active input, in the same transaction as its original.
pub(in crate::core) fn register(
    tx: &WriteTx<'_>,
    version: &StoredVersion,
    previous: Option<&StoredVersion>,
) -> Result<()> {
    if let Some(previous) = previous {
        if version_key(previous) != version_key(version) {
            tx.remove_raw(Table::Settings, &version_key(previous))?;
        }
    }
    let file = version.record.file;
    let old = tx.get_sealed::<FileCursor>(Table::Settings, &file_key(file))?;
    let mut oldest = version.time_ms;
    if let Some(old) = &old {
        oldest = oldest.min(old.oldest_time_epoch_ms);
    } else if let Some(state) = tx.file_state(&file)?
        && state.current != version.record.id
    {
        // The previous current version was implicit until a second active
        // input arrived. Restore it before the caller replaces the entry.
        tx.put_sealed(
            Table::Settings,
            &version_key_at(file, state.time_ms, state.current),
            &(),
        )?;
        oldest = oldest.min(state.time_ms);
    }
    tx.put_sealed(Table::Settings, &version_key(version), &())?;
    let next = FileCursor {
        oldest_time_epoch_ms: oldest,
        ..old.unwrap_or_default()
    };
    tx.put_sealed(Table::Settings, &file_key(file), &next)
}

fn only_current_candidate(tx: &impl TxRead, file: FileId, state: &FileState) -> Result<bool> {
    let prefix = version_prefix(file);
    let rows = tx.range_raw_bounded(Table::Settings, &prefix, Some(&end(&prefix)), 2, 128, 64)?;
    if let [(key, value)] = rows.as_slice()
        && *key == version_key_at(file, state.time_ms, state.current)
    {
        tx.open_sealed::<()>(Table::Settings, key, value)?;
        return Ok(true);
    }
    Ok(false)
}

fn drop_current_candidate(
    tx: &WriteTx<'_>,
    file: FileId,
    old: &FileCursor,
    version_key: &[u8],
) -> Result<()> {
    if let Some(due) = old.next_due_epoch_ms {
        tx.remove_raw(Table::Settings, &due_key(file, due, old.queue_position))?;
    }
    tx.remove_raw(Table::Settings, version_key)?;
    tx.remove_raw(Table::Settings, &file_key(file))
}

/// Invalidate only the changed file; future-only files cause no idle writes.
pub(in crate::core) fn touch(tx: &WriteTx<'_>, file: FileId) -> Result<()> {
    let Some(old) = tx.get_sealed::<FileCursor>(Table::Settings, &file_key(file))? else {
        return Ok(());
    };
    let policy = r::policy(tx)?;
    let state = tx.file_state(&file)?;
    let trash_due = state
        .as_ref()
        .filter(|state| state.deleted)
        .and_then(|state| deadline(state.time_ms, policy.effective_trash_max_age_ms()));
    if policy.min_versions_per_file > 0
        && let Some(state) = &state
        && !state.deleted
        && only_current_candidate(tx, file, state)?
    {
        return drop_current_candidate(
            tx,
            file,
            &old,
            &version_key_at(file, state.time_ms, state.current),
        );
    }
    let version_due = deadline(
        old.oldest_time_epoch_ms,
        policy.effective_version_max_age_ms(),
    );
    let next = FileCursor {
        oldest_time_epoch_ms: old.oldest_time_epoch_ms,
        next_due_epoch_ms: earlier(version_due, trash_due),
        ..Default::default()
    };
    write_file(tx, file, Some(&old), &next)
}

pub(in crate::core) fn touch_version(tx: &WriteTx<'_>, version: VersionId) -> Result<()> {
    if let Some(row) = super::entry_store::location(tx, &version)? {
        touch(
            tx,
            FileId(crate::core::helpers::try_bytes_into(&row.file_id)?),
        )?;
    }
    Ok(())
}

/// Rank-changing retirement controls need only the bounded file task header.
pub(in crate::core) fn invalidate_version(tx: &WriteTx<'_>, version: VersionId) -> Result<()> {
    if let Some(row) = super::entry_store::location(tx, &version)? {
        let file = FileId(crate::core::helpers::try_bytes_into(&row.file_id)?);
        if let Some(old) = tx.get_sealed::<FileCursor>(Table::Settings, &file_key(file))? {
            let next = FileCursor {
                oldest_time_epoch_ms: old.oldest_time_epoch_ms,
                next_due_epoch_ms: Some(0),
                ..Default::default()
            };
            write_file(tx, file, Some(&old), &next)?;
        }
    }
    Ok(())
}

/// A compacted projection leaves the version table, so its candidate key goes
/// with it; a scan would otherwise meet a key without a version.
pub(in crate::core) fn forget_version(tx: &WriteTx<'_>, version: &StoredVersion) -> Result<()> {
    tx.remove_raw(Table::Settings, &version_key(version))
}

pub(in crate::core) fn policy_changed(tx: &WriteTx<'_>) -> Result<()> {
    tx.put_sealed(Table::Settings, SWEEP_KEY, &Sweep::default())
}

pub(in crate::core) fn reset(tx: &WriteTx<'_>) -> Result<()> {
    for prefix in [VERSION_PREFIX, FILE_PREFIX, DUE_PREFIX] {
        loop {
            let keys = tx.range_raw(
                Table::Settings,
                prefix,
                Some(&end(prefix)),
                CANDIDATE_FILE_BATCH_MAX_COUNT,
            )?;
            if keys.is_empty() {
                break;
            }
            for (key, _) in keys {
                tx.remove_raw(Table::Settings, &key)?;
            }
        }
    }
    tx.remove_raw(Table::Settings, QUEUE_POSITION_KEY)?;
    tx.remove_raw(Table::Settings, SWEEP_KEY)
}

struct FileChange {
    file: FileId,
    before: Option<FileCursor>,
    implicit_version: Option<Vec<u8>>,
    after: FileCursor,
}
struct OmittedCandidate {
    file: FileId,
    before: FileCursor,
    version_key: Vec<u8>,
}
/// Apply this plan before publishing its proposal in the same business transaction.
pub(in crate::core) struct Plan {
    pub(in crate::core) targets: Vec<VersionId>,
    files: Vec<FileChange>,
    omit: Vec<OmittedCandidate>,
    sweep: Option<(Sweep, Option<Sweep>)>,
}

impl Plan {
    pub(in crate::core) fn apply(&self, tx: &WriteTx<'_>) -> Result<()> {
        for change in &self.files {
            if let Some(key) = &change.implicit_version
                && tx.file_state(&change.file)?.is_none_or(|state| {
                    version_key_at(change.file, state.time_ms, state.current) != *key
                })
            {
                return Err(Error::Corrupted("Implicit policy candidate changed".into()));
            }
            if tx
                .get_sealed::<FileCursor>(Table::Settings, &file_key(change.file))?
                .as_ref()
                != change.before.as_ref()
            {
                return Err(Error::Corrupted(
                    "Policy candidate file changed during preparation".into(),
                ));
            }
        }
        for candidate in &self.omit {
            let Some(state) = tx.file_state(&candidate.file)? else {
                return Err(Error::Corrupted(
                    "Sole policy candidate disappeared during sweep".into(),
                ));
            };
            if state.deleted
                || version_key_at(candidate.file, state.time_ms, state.current)
                    != candidate.version_key
                || !only_current_candidate(tx, candidate.file, &state)?
                || tx
                    .get_sealed::<FileCursor>(Table::Settings, &file_key(candidate.file))?
                    .as_ref()
                    != Some(&candidate.before)
            {
                return Err(Error::Corrupted(
                    "Sole policy candidate changed during sweep".into(),
                ));
            }
        }
        if let Some((before, _)) = &self.sweep {
            if tx.get_sealed::<Sweep>(Table::Settings, SWEEP_KEY)?.as_ref() != Some(before) {
                return Err(Error::Corrupted(
                    "Policy candidate sweep changed during preparation".into(),
                ));
            }
        } else if tx
            .get_sealed::<Sweep>(Table::Settings, SWEEP_KEY)?
            .is_some()
        {
            return Err(Error::Corrupted(
                "Policy changed during candidate preparation".into(),
            ));
        }
        for candidate in &self.omit {
            drop_current_candidate(
                tx,
                candidate.file,
                &candidate.before,
                &candidate.version_key,
            )?;
        }
        for change in &self.files {
            if let Some(key) = &change.implicit_version {
                tx.put_sealed(Table::Settings, key, &())?;
            }
            write_file(tx, change.file, change.before.as_ref(), &change.after)?;
        }
        if let Some((_, after)) = &self.sweep {
            match after {
                Some(after) => tx.put_sealed(Table::Settings, SWEEP_KEY, after)?,
                None => tx.remove_raw(Table::Settings, SWEEP_KEY)?,
            }
        }
        Ok(())
    }
}

fn already_proposed(tx: &impl TxRead, id: VersionId) -> Result<bool> {
    let mut covered = false;
    super::retirement_work::visit_target(tx, &id, |proposal| {
        if !r::cancelled(tx, &proposal)? && !r::rejected(tx, &proposal.id)?.contains(&id) {
            covered = true;
        }
        Ok(())
    })?;
    Ok(covered)
}

pub(in crate::core) fn prepare(
    tx: &impl TxRead,
    own: DeviceId,
    now_epoch_ms: u64,
) -> Result<Option<Plan>> {
    let mut plan = Plan {
        targets: Vec::new(),
        files: Vec::new(),
        omit: Vec::new(),
        sweep: None,
    };
    if let Some(sweep) = tx.get_sealed::<Sweep>(Table::Settings, SWEEP_KEY)? {
        let policy = r::policy(tx)?;
        if sweep.after_file_id.as_ref().is_some_and(|v| v.len() != 16) {
            return Err(Error::Corrupted(
                "Invalid policy candidate sweep cursor".into(),
            ));
        }
        let mut start = sweep.after_file_id.clone().unwrap_or_default();
        if !start.is_empty() {
            start.push(0);
        }
        let rows = tx.range_raw(Table::Entries, &start, None, CANDIDATE_FILE_BATCH_MAX_COUNT)?;
        for (key, _) in &rows {
            let file = FileId(crate::core::helpers::try_bytes_into(key)?);
            let before = tx.get_sealed::<FileCursor>(Table::Settings, &file_key(file))?;
            if policy.min_versions_per_file > 0
                && let Some(old) = &before
                && let Some(state) = tx.file_state(&file)?
                && !state.deleted
                && only_current_candidate(tx, file, &state)?
            {
                plan.omit.push(OmittedCandidate {
                    file,
                    before: old.clone(),
                    version_key: version_key_at(file, state.time_ms, state.current),
                });
                continue;
            }
            let (oldest_time_epoch_ms, implicit_version) = match &before {
                Some(before) => (before.oldest_time_epoch_ms, None),
                None if policy.min_versions_per_file == 0 => {
                    let state = tx
                        .file_state(&file)?
                        .ok_or_else(|| Error::Corrupted("Policy sweep entry disappeared".into()))?;
                    (
                        state.time_ms,
                        Some(version_key_at(file, state.time_ms, state.current)),
                    )
                }
                None => continue,
            };
            plan.files.push(FileChange {
                file,
                before,
                implicit_version,
                after: FileCursor {
                    oldest_time_epoch_ms,
                    next_due_epoch_ms: Some(0),
                    ..Default::default()
                },
            });
        }
        let after = rows
            .last()
            .filter(|_| rows.len() == CANDIDATE_FILE_BATCH_MAX_COUNT)
            .map(|(key, _)| Sweep {
                after_file_id: Some(key.clone()),
            });
        plan.sweep = Some((sweep, after));
        if plan.files.is_empty() {
            return Ok(Some(plan));
        }
    }
    let (file, before, implicit_version) = if let Some(change) = plan.files.first() {
        (
            change.file,
            change.after.clone(),
            change.implicit_version.as_ref(),
        )
    } else {
        let due_end = [
            DUE_PREFIX,
            now_epoch_ms.to_be_bytes().as_slice(),
            &[0xff; 25],
        ]
        .concat();
        let due = tx.range_raw_bounded(Table::Settings, DUE_PREFIX, Some(&due_end), 1, 128, 64)?;
        let Some((key, sealed)) = due.first() else {
            return Ok(None);
        };
        tx.open_sealed::<()>(Table::Settings, key, sealed)?;
        if key.len() != DUE_PREFIX.len() + 32 {
            return Err(Error::Corrupted("Invalid policy candidate due key".into()));
        }
        let file = FileId(crate::core::helpers::try_bytes_into(
            &key[DUE_PREFIX.len() + 16..],
        )?);
        let before = tx
            .get_sealed::<FileCursor>(Table::Settings, &file_key(file))?
            .ok_or_else(|| Error::Corrupted("Policy candidate due file is missing".into()))?;
        if before
            .next_due_epoch_ms
            .is_none_or(|due| due_key(file, due, before.queue_position) != *key)
        {
            return Err(Error::Corrupted(
                "Policy candidate due deadline differs".into(),
            ));
        }
        (file, before, None)
    };
    let prefix = version_prefix(file);
    if !before.cursor.is_empty()
        && (before.cursor.len() != prefix.len() + 40 || !before.cursor.starts_with(&prefix))
    {
        return Err(Error::Corrupted(
            "Invalid policy candidate file cursor".into(),
        ));
    }
    let mut start = if before.cursor.is_empty() {
        prefix.clone()
    } else {
        before.cursor.clone()
    };
    if !before.cursor.is_empty() {
        start.push(0);
    }
    let rows = if let Some(key) = implicit_version {
        vec![(key.clone(), Vec::new())]
    } else {
        tx.range_raw_bounded(
            Table::Settings,
            &start,
            Some(&end(&prefix)),
            CANDIDATE_INPUT_BATCH_MAX_COUNT,
            128,
            64,
        )?
    };
    let state = tx
        .file_state(&file)?
        .ok_or_else(|| Error::Corrupted("Policy candidate file has no entry".into()))?;
    let mut protected_conflict_ancestors = std::collections::BTreeSet::new();
    let mut non_tombstone_heads = Vec::new();
    for &head in &state.heads {
        if let Some(v) = tx.version(&head)?
            && matches!(
                v.record.body,
                crate::core::index::VersionBody::Content(_)
                    | crate::core::index::VersionBody::Directory(_)
            )
        {
            non_tombstone_heads.push(head);
        }
    }
    if non_tombstone_heads.len() >= 2 {
        let mut stack = non_tombstone_heads;
        while let Some(current) = stack.pop() {
            let Some(v) = tx.version(&current)? else {
                continue;
            };
            for &parent in &v.record.parents {
                if tx.retired(&parent)?.is_none()
                    && tx.version(&parent)?.is_some_and(|p| p.record.file == file)
                    && protected_conflict_ancestors.insert(parent)
                {
                    stack.push(parent);
                }
            }
        }
    }
    let policy = r::policy(tx)?;
    let version_age_ms = policy.effective_version_max_age_ms();
    let trash_age_ms = policy.effective_trash_max_age_ms();
    let trash_due = state
        .deleted
        .then(|| deadline(state.time_ms, trash_age_ms))
        .flatten();
    let mut after = before.clone();
    for (key, sealed) in &rows {
        tx.open_sealed::<()>(Table::Settings, key, sealed)?;
        if key.len() != prefix.len() + 40 {
            return Err(Error::Corrupted(
                "Invalid policy candidate version key".into(),
            ));
        }
        let id = VersionId(crate::core::helpers::try_bytes_into(
            &key[key.len() - 32..].iter().map(|b| !b).collect::<Vec<_>>(),
        )?);
        let version = tx
            .version(&id)?
            .ok_or_else(|| Error::Corrupted("Policy candidate version is missing".into()))?;
        if version_key(&version) != *key {
            return Err(Error::Corrupted(
                "Policy candidate version order differs".into(),
            ));
        }
        after.cursor = key.clone();
        if tx.retired(&id)?.is_some() {
            continue;
        }
        let rank = after.kept_version_count;
        after.kept_version_count = rank
            .checked_add(1)
            .ok_or_else(|| Error::Corrupted("Policy version rank overflow".into()))?;
        if super::version_children::is_protected(tx, own, &id)?
            || protected_conflict_ancestors.contains(&id)
            || already_proposed(tx, id)?
        {
            continue;
        }
        let due = earlier(
            trash_due,
            (rank >= u64::from(policy.min_versions_per_file))
                .then(|| deadline(version.time_ms, version_age_ms))
                .flatten(),
        );
        match due {
            Some(due) if due <= now_epoch_ms => plan.targets.push(id),
            Some(due) => {
                after.next_future_epoch_ms = earlier(after.next_future_epoch_ms, Some(due))
            }
            None => {}
        }
    }
    if rows.len() == CANDIDATE_INPUT_BATCH_MAX_COUNT {
        after.next_due_epoch_ms = Some(now_epoch_ms);
    } else {
        after.next_due_epoch_ms = after.next_future_epoch_ms;
        after.cursor.clear();
        after.kept_version_count = 0;
        after.next_future_epoch_ms = None;
    }
    if let Some(change) = plan.files.iter_mut().find(|change| change.file == file) {
        change.after = after;
    } else {
        plan.files.push(FileChange {
            file,
            before: Some(before),
            implicit_version: None,
            after,
        });
    }
    Ok(Some(plan))
}

#[cfg(test)]
mod prefix_boundary_tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn forged_policy_candidate_deadline_cannot_trigger_early_work() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store =
            super::super::metadata_store::MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[9; 32], false)?;
        let tx = store.write()?;
        let file = FileId([1; 16]);
        write_file(
            &tx,
            file,
            None,
            &FileCursor {
                next_due_epoch_ms: Some(100),
                ..Default::default()
            },
        )?;
        let own = DeviceId([2; 32]);
        assert!(prepare(&tx, own, 10)?.is_none());
        let cursor: FileCursor = tx
            .get_sealed(Table::Settings, &file_key(file))?
            .ok_or_else(|| Error::Corrupted("Missing fixture policy candidate".into()))?;
        let legitimate = due_key(file, 100, cursor.queue_position);
        assert_eq!(tx.get_raw(Table::Settings, &legitimate)?, Some(Vec::new()));
        tx.put_raw(
            Table::Settings,
            &due_key(file, 10, cursor.queue_position),
            &[],
        )?;
        assert!(matches!(prepare(&tx, own, 10), Err(Error::Corrupted(_))));
        assert_eq!(tx.get_raw(Table::Settings, &legitimate)?, Some(Vec::new()));
        Ok(())
    }

    #[test]
    fn candidate_version_range_includes_all_trailing_ff_file_ids() {
        for mut identity in [[127; 16], [255; 16]] {
            identity[15] = 255;
            let prefix = version_prefix(FileId(identity));
            let mut previous = identity;
            previous[15] = 254;
            let previous = version_prefix(FileId(previous));
            let keys: BTreeSet<Vec<u8>> = [prefix.clone(), previous]
                .into_iter()
                .flat_map(|base| {
                    [vec![0; 40], vec![255; 40]]
                        .into_iter()
                        .map(move |tail| [base.clone(), tail].concat())
                })
                .collect();
            let rows = keys.range(prefix.clone()..end(&prefix)).collect::<Vec<_>>();
            assert_eq!(rows.len(), 2);
            assert!(rows.iter().all(|key| key.starts_with(&prefix)));
        }
    }
}
