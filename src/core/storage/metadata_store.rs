//! The local index database (redb), sealed under a device-local storage key.
//!
//! Configuration wraps, encrypted segments, segment metadata, frontiers and
//! count/marker rows retain their existing plaintext boundaries. Sealed values
//! bind their table and key; public Settings schema, CAS queue cursor and
//! authenticated retention winner rows are explicit exceptions.
//! Path-derived keys are keyed hashes. Protobuf byte wrappers retain complete
//! original segment ciphertexts without changing their signatures or identities.

#[cfg(test)]
thread_local! {
    pub(in crate::core) static AUTHOR_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// What a test compares to show that an open database file was not rewritten.
///
/// Unix compares the whole file. Windows locks an open redb file against reads
/// through any other handle, so there the length and last write time stand in.
#[cfg(test)]
pub(in crate::core) fn unchanged_file_evidence(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    #[cfg(windows)]
    {
        let metadata = std::fs::metadata(path)?;
        let modified = metadata
            .modified()?
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(std::io::Error::other)?;
        Ok([
            metadata.len().to_le_bytes(),
            (modified.as_nanos() as u64).to_le_bytes(),
        ]
        .concat())
    }
    #[cfg(not(windows))]
    std::fs::read(path)
}

use super::kv::{
    KvBackend, KvDatabase, KvDurability, KvReadTable, KvReadTx, KvReadableTable, KvTableError,
    KvWriteTable, KvWriteTx, MetadataBackendKind, TableDef,
};
use super::local_crypto::LocalCrypto;
#[cfg(test)]
use crate::core::crypto::EncryptionAlgorithm;
use crate::core::index::{
    DeviceId, FileId, IndexRecord, KeyEpoch, MemberRecord, SegmentRef, VaultId, VersionId,
    VersionRecord,
};
use crate::core::work_metrics::{
    Counter::{RedbCommitDuration, RedbDurabilityBarrierCommit},
    record, timed,
};
use crate::core::{
    Error, Result,
    helpers::try_bytes_into,
    wire::{HashedBytes, WireValue},
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::borrow::Cow;
use std::sync::Arc;
use zeroize::Zeroizing;

type Def = TableDef<'static>;

/// Every table of the local database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::core) enum Table {
    /// Sealed vault identity and device seed.
    Identity,
    /// Sealed epoch keys by big-endian epoch.
    EpochKeys,
    /// FileId → sole selected input and derived head/path view.
    Entries,
    /// Keyed owner ‖ content hash ‖ page ordinal → sealed local value bytes.
    LocalValuePages,
    /// Unit hash → reference and cache state with the lowest-index pack range.
    UnitIndex,
    /// Pending u64be → sealed locally committed original and fixed commit facts.
    Pending,
    /// Optional own sequence and ordinal → sealed original retained for member return.
    ReturnJournal,
    /// Optional plan identity → sealed applied reclamation plan with its author and position.
    ReclamationPlans,
    /// Optional plan ‖ author ‖ seq ‖ ordinal → sealed applied reclamation completion.
    ReclamationCompletions,
    /// Optional anchor ‖ plan → sealed plan facts with the verdict of an admitted anchor.
    AnchorPlans,
    /// Optional plan ‖ store → sealed state of a plan this device executes.
    ReclaimTasks,
    /// Job identity → sealed derived metadata copy/switch checkpoint.
    CompactionJournal,
    /// Intern u64be → complete remote PackId80.
    Packs,
    /// Complete remote PackId80 → nonzero intern identity.
    PackIds,
    /// Intern u64be ‖ group position u32be → how the pack's units of that group are encrypted.
    PackEncryptions,
    ManifestPages,
    /// Owner32 ‖ slot u64be → immutable local pack preparation.
    PackSlots,
    /// Open staging filename → sealed committed pack state.
    OpenStagingPacks,
    /// Unit hash ‖ open staging filename → sealed committed range.
    OpenStagingUnits,
    /// parent lookup ‖ child lookup ‖ FileId → one live namespace contender.
    Namespace,
    /// (parent hash, child hash) → derived directory entry.
    Dirs,
    /// FileId ‖ VersionId → sole noncurrent retained original input.
    Versions,
    /// FileId → path and time of a deleted file.
    Trash,
    /// device ‖ seq → segment wire bytes, own and received.
    Segments,
    /// device ‖ seq → segment metadata.
    SegmentMeta,
    /// Immutable accepted/proof segment identity, retained after body collection.
    SegmentHashes,
    /// Segment hash prefix → sealed current-entry source receipt.
    EntrySources,
    /// device → highest accepted segment (anti-rollback).
    SeenFrontier,
    /// device → immutable admission and current materialized member view.
    Members,
    /// own seq → nothing; own segments not yet acknowledged by a store or peer.
    Unpublished,
    /// own seq (8) → sealed count; own seq ‖ ordinal (4) → original unpublished input.
    UnpublishedVersions,
    /// VersionId ‖ own seq ‖ ordinal → empty for accepted unpublished sources.
    UnpublishedProtection,
    /// store ‖ device → highest seq known present in that store.
    StoreMarks,
    /// Device-local settings, with public schema/CAS cursor/authenticated winner rows.
    Settings,
    /// unit hash ‖ pack hash → pack length ‖ offset ‖ length, from
    /// `PackLocator` records.
    PackLocators,
    /// store ‖ pack hash → pack length; packs known present in that store.
    StorePacks,
    /// Optional device-local snapshot of pack liveness at an admitted anchor.
    PackUsage,
    /// device → (seq, latest `SyncPosition` that device published).
    SyncPositions,
    /// device → highest seq whose segments' content is all held locally.
    ContentMarks,
    /// device ‖ seq → version ids carried by that segment (version segments only).
    SegVersions,
    /// store → nothing; stores that carry content (not peers).
    ContentStores,
    /// RetirementId → proposal, including the policy grace at publication.
    Retirements,
    /// effect epoch milliseconds (big endian) ‖ RetirementId → empty.
    RetireDue,
    /// target VersionId ‖ RetirementId → mandatory sealed LocalRetirementTarget.
    RetireTargets,
    /// due epoch milliseconds ‖ RetirementId ‖ phase [‖ target] → sealed target ordinal.
    RetireWork,
    /// target VersionId → sealed, incomplete related-proposal evaluation.
    RetireEvaluation,
    /// RetirementId → cancellation stamps (arrival order independent).
    RetirementCancels,
    /// VersionId → effect time and local/store drop deadlines.
    RetiredVersions,
    /// device ‖ seq → retention policy publication.
    RetentionPolicies,
    /// Complemented time ‖ author ‖ sequence → sealed publication digest.
    RetentionPolicyOrder,
    /// store ‖ object name → first observation / repack deletion deadline.
    StoreGc,
    /// device ‖ seq ‖ ordinal → non-version index record for snapshot replay.
    IndexEvents,
    /// Original authority inputs, separate from ordinary locator/retirement inputs.
    AuthorityInputs,
    /// Source position/kind/target hints; original inputs remain authoritative.
    AuthorIndex,
    /// RetirementId → targets rejected at grace by any device (set union).
    RetirementRejected,
    /// Version identity to current/history location and replay provenance.
    VersionIndex,
    /// parent VersionId ‖ child VersionId → sealed empty; original parents are authoritative.
    VersionChildren,
    /// One typed shared or local content occurrence per unit/owner/ordinal.
    UnitRefs,
    /// Local FileId/ordinal/unit reverse index for exact ownership changes.
    LocalUnitRefs,
    /// Canonical directory paths, once per directory lookup identity.
    DirectoryPaths,
    /// Complete original bootstrap carriers, including ordinary causal parents.
    BootstrapSources,
    /// Permanent original permission carriers and their required atomic companions.
    AuthoritySegments,
    /// Device/permission counter to exact original ordinary position and hash.
    AuthorityMap,
    /// Claim segment key → sealed device-local notice decision.
    RecoveryClaims,
    /// Public ciphertext wraps for independent local unlock sources.
    UnlockWraps,
    /// Encrypted device-local store credential references.
    StoreCredentials,
    /// Device-local sealed reclaimer settings, keyed by store identity.
    StoreReclaimers,
    /// Entry identity → local-only file or directory.
    LocalEntries,
    /// Path hash → identity of the local-only entry at that path.
    LocalPaths,
    /// (parent hash, child hash) → local-only child.
    LocalChildren,
    /// Immutable complete approved checkpoint contributions, retained across generations.
    CheckpointContributions,
    /// Atomic sealed access-audit events outside the shared index.
    AuditOutbox,
    /// Sealed audit cursors and unfinished-operation markers.
    AuditCursor,
    AuditCache,
    /// Admitted anchors by big-endian height.
    Anchors,
    /// Current admitted anchor identity and height.
    AnchorHead,
    /// Irreplaceable vote locks by preceding anchor identity.
    AnchorLocks,
    /// Signed candidate fences by candidate and canonical object identity.
    Fences,
    /// Optional permanent original union, created by checkpoint preparation.
    /// It is outside ALL because ordinary fresh databases do not contain it.
    CheckpointMergedOriginals,
    /// Optional, disposable local whole-file volume map; absent on older clients.
    VolumePlacement,
    /// Optional page digest → empty: manifest pages a live segment carries,
    /// that no admitted compaction has covered since; created on first use.
    CarriedPages,
}

impl Table {
    pub(in crate::core) const ALL: [Self; 72] = [
        Self::Identity,
        Self::EpochKeys,
        Self::Entries,
        Self::LocalValuePages,
        Self::UnitIndex,
        Self::Pending,
        Self::CompactionJournal,
        Self::Packs,
        Self::PackIds,
        Self::PackEncryptions,
        Self::ManifestPages,
        Self::PackSlots,
        Self::OpenStagingPacks,
        Self::OpenStagingUnits,
        Self::Namespace,
        Self::Dirs,
        Self::Versions,
        Self::Trash,
        Self::Segments,
        Self::SegmentMeta,
        Self::SegmentHashes,
        Self::EntrySources,
        Self::SeenFrontier,
        Self::Members,
        Self::Unpublished,
        Self::UnpublishedVersions,
        Self::UnpublishedProtection,
        Self::StoreMarks,
        Self::Settings,
        Self::PackLocators,
        Self::StorePacks,
        Self::SyncPositions,
        Self::ContentMarks,
        Self::SegVersions,
        Self::ContentStores,
        Self::Retirements,
        Self::RetireDue,
        Self::RetireTargets,
        Self::RetireWork,
        Self::RetireEvaluation,
        Self::RetirementCancels,
        Self::RetiredVersions,
        Self::RetentionPolicies,
        Self::RetentionPolicyOrder,
        Self::StoreGc,
        Self::IndexEvents,
        Self::AuthorityInputs,
        Self::AuthorIndex,
        Self::RetirementRejected,
        Self::VersionIndex,
        Self::VersionChildren,
        Self::UnitRefs,
        Self::LocalUnitRefs,
        Self::DirectoryPaths,
        Self::BootstrapSources,
        Self::AuthoritySegments,
        Self::AuthorityMap,
        Self::RecoveryClaims,
        Self::UnlockWraps,
        Self::StoreCredentials,
        Self::StoreReclaimers,
        Self::LocalEntries,
        Self::LocalPaths,
        Self::LocalChildren,
        Self::CheckpointContributions,
        Self::AuditOutbox,
        Self::AuditCursor,
        Self::AuditCache,
        Self::Anchors,
        Self::AnchorHead,
        Self::AnchorLocks,
        Self::Fences,
    ];

    pub(in crate::core) fn name(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::EpochKeys => "epoch_keys",
            Self::Entries => "entries",
            Self::LocalValuePages => "local_value_pages",
            Self::UnitIndex => "unit_index",
            Self::Pending => "pending",
            Self::ReturnJournal => "return_journal",
            Self::ReclamationPlans => "reclamation_plans",
            Self::ReclamationCompletions => "reclamation_completions",
            Self::AnchorPlans => "anchor_plans",
            Self::ReclaimTasks => "reclaim_tasks",
            Self::CompactionJournal => "compaction_journal",
            Self::Packs => "packs",
            Self::PackIds => "pack_ids",
            Self::PackEncryptions => "pack_encryptions",
            Self::ManifestPages => "manifest_pages",
            Self::PackSlots => "pack_slots",
            Self::OpenStagingPacks => "open_staging_packs",
            Self::OpenStagingUnits => "open_staging_units",
            Self::Namespace => "namespace",
            Self::Dirs => "directories",
            Self::Versions => "versions",
            Self::Trash => "trash",
            Self::Segments => "segments",
            Self::SegmentMeta => "segment_meta",
            Self::SegmentHashes => "segment_hashes",
            Self::EntrySources => "entry_sources",
            Self::SeenFrontier => "seen_frontier",
            Self::Members => "members",
            Self::Unpublished => "unpublished",
            Self::UnpublishedVersions => "unpublished_versions",
            Self::UnpublishedProtection => "unpublished_protection",
            Self::StoreMarks => "store_marks",
            Self::Settings => "settings",
            Self::PackLocators => "pack_locators",
            Self::StorePacks => "store_packs",
            Self::PackUsage => "pack_usage",
            Self::SyncPositions => "sync_positions",
            Self::ContentMarks => "content_marks",
            Self::SegVersions => "segment_versions",
            Self::ContentStores => "content_stores",
            Self::Retirements => "retirements",
            Self::RetireDue => "retirement_due",
            Self::RetireTargets => "retirement_targets",
            Self::RetireWork => "retirement_work",
            Self::RetireEvaluation => "retirement_evaluation",
            Self::RetirementCancels => "retirement_cancellations",
            Self::RetiredVersions => "retired_versions",
            Self::RetentionPolicies => "retention_policies",
            Self::RetentionPolicyOrder => "retention_policy_order",
            Self::StoreGc => "store_gc",
            Self::IndexEvents => "index_events",
            Self::AuthorityInputs => "authority_inputs",
            Self::AuthorIndex => "author_index",
            Self::RetirementRejected => "retirement_rejected",
            Self::VersionIndex => "version_locations",
            Self::VersionChildren => "version_children",
            Self::UnitRefs => "unit_refs",
            Self::LocalUnitRefs => "local_unit_refs",
            Self::DirectoryPaths => "directory_paths",
            Self::BootstrapSources => "bootstrap_sources",
            Self::AuthoritySegments => "authority_segments",
            Self::AuthorityMap => "authority_map",
            Self::RecoveryClaims => "recovery_claims",
            Self::UnlockWraps => "unlock_sources",
            Self::StoreCredentials => "store_credentials",
            Self::StoreReclaimers => "store_reclaimers",
            Self::LocalEntries => "local_entries",
            Self::LocalPaths => "local_paths",
            Self::LocalChildren => "local_children",
            Self::CheckpointContributions => "checkpoint_contributions",
            Self::AuditOutbox => "audit_outbox",
            Self::AuditCursor => "audit_cursor",
            Self::AuditCache => "audit_cache",
            Self::Anchors => "anchors",
            Self::AnchorHead => "anchor_head",
            Self::AnchorLocks => "anchor_locks",
            Self::Fences => "fences",
            Self::CheckpointMergedOriginals => "checkpoint_merged_originals",
            Self::VolumePlacement => "volume_placement",
            Self::CarriedPages => "carried_manifest_pages",
        }
    }

    pub(in crate::core) fn definition(self) -> Def {
        match self {
            Self::CheckpointContributions | Self::CheckpointMergedOriginals => ORIGINAL_POOL,
            _ => TableDef::new(self.name()),
        }
    }

    fn pool_prefix(self) -> Option<u8> {
        match self {
            Self::CheckpointContributions => Some(CONTRIBUTION_POOL_RANGE.start[0]),
            Self::CheckpointMergedOriginals => Some(MERGED_POOL_RANGE.start[0]),
            _ => None,
        }
    }

    pub(in crate::core) fn storage_key(self, key: &[u8]) -> Cow<'_, [u8]> {
        match self.pool_prefix() {
            Some(prefix) => Cow::Owned([&[prefix], key].concat()),
            None => Cow::Borrowed(key),
        }
    }

    pub(in crate::core) fn logical_key(self, stored: &[u8]) -> Result<&[u8]> {
        match self.pool_prefix() {
            Some(prefix) => stored
                .strip_prefix(&[prefix])
                .ok_or_else(|| Error::Corrupted("Original pool key scope differs".into())),
            None => Ok(stored),
        }
    }

    fn storage_bounds<'a>(
        self,
        start: &'a [u8],
        end: Option<&'a [u8]>,
    ) -> (Cow<'a, [u8]>, Option<Cow<'a, [u8]>>) {
        (
            self.storage_key(start),
            end.map(|key| self.storage_key(key)).or_else(|| {
                self.pool_prefix()
                    .map(|prefix| Cow::Owned(vec![prefix + 1]))
            }),
        )
    }
}

pub(in crate::core) const ORIGINAL_POOL: Def = TableDef::new("checkpoint_original_pool");
// The storage prefix distinguishes the admitted catalogue from the
// materialized union while keeping each logical authentication domain.
pub(in crate::core) const CONTRIBUTION_POOL_RANGE: std::ops::Range<&[u8]> = &[1]..&[2];
pub(in crate::core) const MERGED_POOL_RANGE: std::ops::Range<&[u8]> = &[2]..&[3];
const MERGED_POOL_COUNT: &[u8] = &[0];
const POOL_GROUP_COUNTS: &[u8] = &[0, 1];

fn pool_group_counts(opened: &impl KvReadableTable) -> Result<Option<[u64; 2]>> {
    opened
        .get(POOL_GROUP_COUNTS)
        .map_err(db_error)?
        .map(|row| {
            let bytes = crate::core::helpers::try_bytes_into::<16>(row.value())?;
            let (counts, _) = bytes.as_chunks::<8>();
            Ok([u64::from_be_bytes(counts[0]), u64::from_be_bytes(counts[1])])
        })
        .transpose()
}

fn adjust_pool_group_count(opened: &mut KvWriteTable<'_>, table: Table, change: i64) -> Result<()> {
    if change == 0 {
        return Ok(());
    }
    let mut counts = pool_group_counts(opened)?.unwrap_or_default();
    let index = usize::from(table == Table::CheckpointMergedOriginals);
    counts[index] = counts[index]
        .checked_add_signed(change)
        .ok_or_else(|| Error::Corrupted("Original pool group count overflow".into()))?;
    if counts == [0, 0] {
        opened.remove(POOL_GROUP_COUNTS).map_err(db_error)?;
    } else {
        let bytes = [counts[0].to_be_bytes(), counts[1].to_be_bytes()].concat();
        opened
            .insert(POOL_GROUP_COUNTS, bytes.as_slice())
            .map_err(db_error)?;
    }
    Ok(())
}

fn pooled_position(
    opened: &impl KvReadableTable,
    table: Table,
    key: &[u8],
) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
    use super::checkpoint_pool_group as group;
    let stored = table.storage_key(key);
    let Some(source) = group::source(key) else {
        return Ok(None);
    };
    let lower = table.storage_key(source);
    let Some(row) = opened
        .range(lower.as_ref()..=stored.as_ref())
        .map_err(db_error)?
        .next_back()
    else {
        return Ok(None);
    };
    let (position, value) = row.map_err(db_error)?;
    if value.value().len() > group::MAX_PHYSICAL_BYTES {
        if value.value().starts_with(group::SEALED_GROUP) {
            return Err(Error::Corrupted(
                "Original pool group exceeds its physical limit".into(),
            ));
        }
        return Ok(None);
    }
    Ok(Some((
        table.logical_key(position.value())?.to_vec(),
        value.value().to_vec(),
    )))
}

fn with_pooled_member<T>(
    opened: &impl KvReadableTable,
    crypto: &LocalCrypto,
    table: Table,
    key: &[u8],
    read: impl FnOnce(&[u8]) -> T,
) -> Result<Option<T>> {
    use super::checkpoint_pool_group as group;
    let stored = table.storage_key(key);
    if let Some(exact) = opened.get(stored.as_ref()).map_err(db_error)? {
        let bytes = exact.value();
        if bytes.starts_with(group::SEALED_MEMBER) {
            return Err(Error::Corrupted(
                "Stored original pool member envelope".into(),
            ));
        }
        if !bytes.starts_with(group::SEALED_GROUP) {
            let maximum = match table {
                Table::CheckpointContributions => super::checkpoint_contributions::MAX_BYTES,
                _ => super::local_value_pages::LOCAL_VALUE_PAGE_BYTES + 128,
            };
            if bytes.len() > maximum {
                return Err(Error::Corrupted(
                    "Original pool value exceeds its physical limit".into(),
                ));
            }
            return Ok(Some(read(bytes)));
        }
    }
    let Some((first, sealed)) = pooled_position(opened, table, key)? else {
        return Ok(None);
    };
    if sealed.starts_with(group::SEALED_GROUP) {
        let members = group::open(crypto, table.name(), &first, &sealed)?;
        return if group::contains(&members, key)? {
            Ok(Some(read(&group::member_envelope(&first, &sealed)?)))
        } else {
            Ok(None)
        };
    }
    if sealed.starts_with(group::SEALED_MEMBER) {
        return Err(Error::Corrupted(
            "Stored original pool member envelope".into(),
        ));
    }
    Ok((first == key).then(|| read(&sealed)))
}

fn visit_pooled_rows(
    opened: &impl KvReadableTable,
    crypto: &LocalCrypto,
    table: Table,
    start: &[u8],
    end: Option<&[u8]>,
    mut visit: impl FnMut(&[u8], &[u8]) -> Result<bool>,
) -> Result<()> {
    use super::checkpoint_pool_group as group;

    let earlier = pooled_position(opened, table, start)?
        .filter(|(_, sealed)| sealed.starts_with(group::SEALED_GROUP))
        .map(|(position, _)| position);
    let (physical_start, physical_end) =
        table.storage_bounds(earlier.as_deref().unwrap_or(start), end);
    let iterator = match physical_end.as_deref() {
        Some(end) => opened.range(physical_start.as_ref()..end),
        None => opened.range(physical_start.as_ref()..),
    }
    .map_err(db_error)?;
    let mut prior_group_end: Option<Vec<u8>> = None;
    for row in iterator {
        let (position, sealed) = row.map_err(db_error)?;
        let first = table.logical_key(position.value())?;
        if prior_group_end
            .as_deref()
            .is_some_and(|previous| first <= previous)
        {
            return Err(Error::Corrupted("Original pool groups overlap".into()));
        }
        let sealed = sealed.value();
        if !sealed.starts_with(group::SEALED_GROUP) {
            if sealed.starts_with(group::SEALED_MEMBER) {
                return Err(Error::Corrupted(
                    "Stored original pool member envelope".into(),
                ));
            }
            if !visit(first, sealed)? {
                return Ok(());
            }
            continue;
        }
        let prefix = group::source(first)
            .ok_or_else(|| Error::Corrupted("Original pool group source is missing".into()))?;
        let members = group::open(crypto, table.name(), first, sealed)?;
        let envelope = group::member_envelope(first, sealed)?;
        for member in members.members() {
            let key = [prefix, member?.suffix].concat();
            if key.as_slice() < start {
                continue;
            }
            if end.is_some_and(|end| key.as_slice() >= end) || !visit(&key, &envelope)? {
                return Ok(());
            }
            prior_group_end = Some(key);
        }
    }
    Ok(())
}

fn track_pool_scan(table: Table, value_bytes: usize) {
    crate::core::work_metrics::record(crate::core::work_metrics::Counter::MetadataScanRow, 1);
    crate::core::performance::metadata_scans::row(table);
    crate::core::work_metrics::metadata_value(value_bytes);
    crate::core::performance::metadata_scans::value(table, value_bytes);
}

fn merged_group_envelope_limit(
    opened: &impl KvReadableTable,
    crypto: &LocalCrypto,
    position: &[u8],
) -> Result<usize> {
    use super::checkpoint_contributions as contributions;
    use crate::core::index::checkpoint::ContributionKind;
    if position.len() != 44 {
        return Ok(usize::MAX);
    }
    let table = Table::CheckpointContributions;
    let source = &position[..40];
    let admitted = [source, &[ContributionKind::Entries as u8], &position[40..]].concat();
    let Some(row) = opened
        .get(table.storage_key(&admitted).as_ref())
        .map_err(db_error)?
    else {
        return Ok(usize::MAX);
    };
    let sealed = row.value();
    if !sealed.starts_with(&[8, 1, 18, 24])
        || !crypto
            .open(table.name(), &admitted, sealed)?
            .starts_with(contributions::POOL_BODY_REFERENCE)
    {
        return Ok(usize::MAX);
    }
    let descriptor = contributions::descriptor_position(source);
    let descriptor_bytes = opened
        .get(table.storage_key(&descriptor).as_ref())
        .map_err(db_error)?
        .map_or(0, |row| row.value().len());
    Ok(super::source_index::INLINE_VERSION_HINT_MAX_BYTES
        .saturating_sub(sealed.len())
        .saturating_sub(descriptor_bytes))
}

fn write_pool_edit(
    opened: &mut KvWriteTable<'_>,
    crypto: &LocalCrypto,
    table: Table,
    key: &[u8],
    value: Option<&[u8]>,
    logical_change: i64,
) -> Result<bool> {
    if table.pool_prefix().is_none() {
        return Ok(false);
    }
    let Some((first, sealed)) = pooled_position(opened, table, key)? else {
        return Ok(false);
    };
    use super::checkpoint_pool_group as group;
    use crate::core::index::checkpoint::ContributionKind;
    if group::source(&first) != group::source(key)
        || (!sealed.starts_with(group::SEALED_GROUP)
            && (value.is_none() || first.as_slice() >= key))
    {
        return Ok(false);
    }
    // Entries can replace a native version hint. Reserve the descriptor's
    // bytes before growing a group that may back that bounded lookup.
    let entries = Some(&(ContributionKind::Entries as u8));
    let envelope_limit = if table == Table::CheckpointMergedOriginals {
        let mut budget = merged_group_envelope_limit(opened, crypto, key)?;
        if sealed.starts_with(group::SEALED_GROUP) {
            let members = group::open(crypto, table.name(), &first, &sealed)?;
            for member in members.members() {
                let position = [&first[..40], member?.suffix].concat();
                budget = budget.min(merged_group_envelope_limit(opened, crypto, &position)?);
            }
        } else {
            budget = budget.min(merged_group_envelope_limit(opened, crypto, &first)?);
        }
        budget
    } else if table == Table::CheckpointContributions
        && (first.get(40) == entries || key.get(40) == entries)
    {
        let source = &first[..40];
        let descriptor = super::checkpoint_contributions::descriptor_position(source);
        opened
            .get(table.storage_key(&descriptor).as_ref())
            .map_err(db_error)?
            .map_or(0, |row| {
                super::source_index::INLINE_VERSION_HINT_MAX_BYTES.saturating_sub(row.value().len())
            })
    } else {
        usize::MAX
    };
    let Some(edit) = group::edit(
        crypto,
        table.name(),
        &first,
        &sealed,
        key,
        value,
        group::bounded_plaintext_bytes(envelope_limit),
    )?
    else {
        return Ok(false);
    };
    let new_count = i64::try_from(edit.rows.len())
        .map_err(|_| Error::Corrupted("Original pool edit count overflow".into()))?;
    adjust_pool_group_count(opened, table, logical_change + 1 - new_count)?;
    opened
        .remove(table.storage_key(&edit.replaced).as_ref())
        .map_err(db_error)?;
    for (position, sealed) in edit.rows {
        opened
            .insert(table.storage_key(&position).as_ref(), sealed.as_slice())
            .map_err(db_error)?;
    }
    Ok(true)
}

/// The frozen baseline copies the admitted physical range but excludes merged
/// carriers. Rebuild the admitted group's logical cardinality with each copy.
pub(in crate::core) fn account_original_pool_baseline_copy(
    opened: &mut KvWriteTable<'_>,
    crypto: &LocalCrypto,
    stored_key: &[u8],
    value: &[u8],
) -> Result<u64> {
    use super::checkpoint_pool_group as group;
    if !value.starts_with(group::SEALED_GROUP) {
        return Ok(1);
    }
    let table = Table::CheckpointContributions;
    let first = table.logical_key(stored_key)?;
    let rows = group::open(crypto, table.name(), first, value)?;
    let count = rows.members().count() as u64;
    adjust_pool_group_count(opened, table, count as i64 - 1)?;
    Ok(count)
}

fn merged_pool_count(table: &impl KvReadableTable) -> Result<Option<u64>> {
    if let Some(row) = table.get(MERGED_POOL_COUNT).map_err(db_error)? {
        return Ok(Some(u64::from_be_bytes(
            crate::core::helpers::try_bytes_into(row.value())?,
        )));
    }
    if table
        .range(MERGED_POOL_RANGE)
        .map_err(db_error)?
        .next()
        .is_some()
    {
        return Err(Error::Corrupted(
            "Original pool carrier count is missing".into(),
        ));
    }
    Ok(None)
}

pub(in crate::core) const ANCHOR_TABLE_MARKER: &[u8] = b"anchor-tables/v1";
const ANCHOR_TABLES: [Table; 4] = [
    Table::Anchors,
    Table::AnchorHead,
    Table::AnchorLocks,
    Table::Fences,
];

fn mark_anchor_tables(tx: &KvWriteTx) -> Result<()> {
    let mut settings = tx
        .open_table(Table::Settings.definition())
        .map_err(db_error)?;
    settings
        .insert(ANCHOR_TABLE_MARKER, b"1".as_slice())
        .map_err(db_error)?;
    Ok(())
}

// A pre-anchor database has none of these tables or the marker. A partial
// installation, or missing tables after initialization, must never be repaired.
fn ensure_anchor_tables(db: &KvDatabase) -> Result<()> {
    let read = db.begin_read().map_err(db_error)?;
    let settings = read
        .open_table(Table::Settings.definition())
        .map_err(db_error)?;
    let marker = settings
        .get(ANCHOR_TABLE_MARKER)
        .map_err(db_error)?
        .map(|value| value.value().to_vec());
    let names = read.list_tables().map_err(db_error)?;
    let present = ANCHOR_TABLES
        .iter()
        .filter(|table| names.iter().any(|name| name == table.name()))
        .count();
    drop(settings);
    drop(read);
    if marker.as_deref() == Some(b"1") && present == ANCHOR_TABLES.len() {
        return Ok(());
    }
    if marker.is_some() || present != 0 {
        return Err(Error::Corrupted(
            "Anchor table initialization is incomplete".into(),
        ));
    }
    let write = db.begin_write().map_err(db_error)?;
    for table in ANCHOR_TABLES {
        write.open_table(table.definition()).map_err(db_error)?;
    }
    mark_anchor_tables(&write)?;
    write.commit().map_err(db_error)?;
    Ok(())
}

pub(in crate::core) const RECLAIMER_TABLE_MARKER: &[u8] = b"store-reclaimers-initialized/v1";
pub(in crate::core) const VERSION_LOCATIONS_UNGROUPED_MARKER: &[u8] =
    b"version-locations-ungrouped/v1";

fn read_version_locations_ungrouped(db: &KvDatabase) -> Result<bool> {
    let read = db.begin_read().map_err(db_error)?;
    let settings = read
        .open_table(Table::Settings.definition())
        .map_err(db_error)?;
    Ok(settings
        .get(VERSION_LOCATIONS_UNGROUPED_MARKER)
        .map_err(db_error)?
        .is_some_and(|v| v.value() == b"1"))
}

fn mark_reclaimer_table(tx: &KvWriteTx) -> Result<()> {
    let mut settings = tx
        .open_table(Table::Settings.definition())
        .map_err(db_error)?;
    settings
        .insert(RECLAIMER_TABLE_MARKER, b"1".as_slice())
        .map_err(db_error)?;
    Ok(())
}

fn ensure_reclaimer_table(db: &KvDatabase) -> Result<()> {
    let read = db.begin_read().map_err(db_error)?;
    let settings = read
        .open_table(Table::Settings.definition())
        .map_err(db_error)?;
    let marker = settings
        .get(RECLAIMER_TABLE_MARKER)
        .map_err(db_error)?
        .map(|value| value.value().to_vec());
    let present = read
        .list_tables()
        .map_err(db_error)?
        .iter()
        .any(|name| name == Table::StoreReclaimers.name());
    drop(settings);
    drop(read);
    if marker.as_deref() == Some(b"1") && present {
        return Ok(());
    }
    if marker.is_some() || present {
        return Err(Error::Corrupted(
            "Reclaimer table initialization is incomplete".into(),
        ));
    }
    let write = db.begin_write().map_err(db_error)?;
    write
        .open_table(Table::StoreReclaimers.definition())
        .map_err(db_error)?;
    mark_reclaimer_table(&write)?;
    write.commit().map_err(db_error)?;
    Ok(())
}

pub(super) fn db_error(error: impl std::fmt::Display) -> Error {
    Error::database(error.to_string())
}

pub use super::vault_config::VaultConfig;

/// Sealed vault and device identity.
#[derive(Serialize, Deserialize)]
pub(in crate::core) struct Identity {
    pub(in crate::core) vault_id: VaultId,
    pub(in crate::core) trust_anchor: crate::core::index::membership::TrustAnchor,
    pub(in crate::core) device_seed: [u8; 32],
    pub(in crate::core) device_name: String,
    pub(in crate::core) genesis_key_epoch: KeyEpoch,
}

impl Drop for Identity {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.device_seed);
    }
}

/// Materialized state of one file.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(in crate::core) struct FileState {
    pub(in crate::core) namespace_kind: crate::core::index::NamespaceKind,
    pub(in crate::core) heads: Vec<VersionId>,
    pub(in crate::core) current: VersionId,
    pub(in crate::core) path: String,
    pub(in crate::core) deleted: bool,
    pub(in crate::core) time_ms: u64,
    /// A directory entry rather than a file; selected by the valid creation roots.
    pub(in crate::core) directory: bool,
}

/// A version and the segment that carried it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::core) struct StoredVersion {
    pub(in crate::core) epoch: KeyEpoch,
    pub(in crate::core) record: VersionRecord,
    pub(in crate::core) device: DeviceId,
    pub(in crate::core) seq: u64,
    /// Exact ordinal in the original signed segment.
    pub(in crate::core) ordinal: u32,
    pub(in crate::core) time_ms: u64,
    /// Complete original record body, including fields outside the version preimage.
    pub(in crate::core) original_record_body: HashedBytes,
}

impl Serialize for StoredVersion {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        self.validate_original()
            .map_err(serde::ser::Error::custom)?;
        #[derive(Serialize)]
        struct Fields<'a> {
            epoch: KeyEpoch,
            file: crate::core::index::FileId,
            original_record_body: &'a HashedBytes,
            device: DeviceId,
            seq: u64,
            ordinal: u32,
            time_ms: u64,
            units: Vec<crate::core::index::UnitRef>,
        }
        Fields {
            epoch: self.epoch,
            file: self.record.file,
            original_record_body: &self.original_record_body,
            device: self.device,
            seq: self.seq,
            ordinal: self.ordinal,
            time_ms: self.time_ms,
            units: match self.record.content() {
                Some(body) if body.units.len() > 1 => body.units.clone(),
                _ => Vec::new(),
            },
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for StoredVersion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Fields {
            epoch: KeyEpoch,
            file: crate::core::index::FileId,
            original_record_body: HashedBytes,
            device: DeviceId,
            seq: u64,
            ordinal: u32,
            time_ms: u64,
            units: Vec<crate::core::index::UnitRef>,
        }
        let fields = Fields::deserialize(deserializer)?;
        let mut pages = crate::core::index::manifest::PageMap::default();
        pages.extend(
            &crate::core::index::manifest::Manifest::build(&fields.units)
                .map_err(serde::de::Error::custom)?,
        );
        let IndexRecord::Version(record) = crate::core::wire::records::decode_record_with_file(
            &fields.original_record_body,
            fields.device,
            crate::core::wire::VersionFile::Local(fields.file),
            &pages,
        )
        .map_err(serde::de::Error::custom)?
        else {
            return Err(serde::de::Error::custom(
                "Stored version body is not a version",
            ));
        };
        Ok(Self {
            epoch: fields.epoch,
            record,
            device: fields.device,
            seq: fields.seq,
            ordinal: fields.ordinal,
            time_ms: fields.time_ms,
            original_record_body: fields.original_record_body,
        })
    }
}

impl StoredVersion {
    pub(in crate::core) fn validate_original(&self) -> Result<()> {
        crate::core::index::validate_record_body(
            &self.original_record_body,
            &IndexRecord::Version(self.record.clone()),
            self.device,
        )
    }
}

/// Original admission and the member's separate materialized current view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::core) struct MemberState {
    pub(in crate::core) admission_body: HashedBytes,
    pub(in crate::core) member: MemberRecord,
}

impl Serialize for MemberState {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        crate::core::index::validate_member_admission(&self.admission_body, &self.member)
            .map_err(serde::ser::Error::custom)?;
        #[derive(Serialize)]
        struct Fields<'a> {
            admission_body: &'a HashedBytes,
            member: &'a MemberRecord,
        }
        Fields {
            admission_body: &self.admission_body,
            member: &self.member,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for MemberState {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Fields {
            admission_body: HashedBytes,
            member: MemberRecord,
        }
        let fields = Fields::deserialize(deserializer)?;
        crate::core::index::validate_member_admission(&fields.admission_body, &fields.member)
            .map_err(serde::de::Error::custom)?;
        Ok(Self {
            admission_body: fields.admission_body,
            member: fields.member,
        })
    }
}

/// Live files and live explicit directory entries at one path.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::core) struct PathEntry {
    pub(in crate::core) path: String,
    pub(in crate::core) files: Vec<FileId>,
    pub(in crate::core) directories: Vec<FileId>,
}

/// One derived child of a directory.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(in crate::core) struct ChildEntry {
    pub(in crate::core) name: String,
    /// Whether a live file path equals parent/name.
    pub(in crate::core) file_paths: u32,
    /// Live paths and explicit directories at or below parent/name/.
    pub(in crate::core) below: u64,
}

/// A deleted file in the trash view.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(in crate::core) struct TrashRow {
    pub(in crate::core) path: String,
    pub(in crate::core) time_ms: u64,
}

/// Metadata of an accepted segment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::core) struct SegmentMeta {
    pub(in crate::core) epoch: KeyEpoch,
    pub(in crate::core) prev: Option<[u8; 32]>,
    pub(in crate::core) hash: [u8; 32],
    /// Zero when an anchor retained record facts without the original container.
    pub(in crate::core) len: u64,
    pub(in crate::core) time_ms: u64,
    pub(in crate::core) deps: Vec<SegmentRef>,
    pub(in crate::core) batch: Option<crate::core::index::BatchPart>,
    /// Original supported format of the authenticated carrying segment.
    #[serde(
        serialize_with = "serialize_segment_format",
        deserialize_with = "deserialize_segment_format"
    )]
    pub(in crate::core) format: u32,
}

fn validate_segment_format(format: u32) -> Result<()> {
    if !crate::core::wire::has_segment_decoder(format) {
        return Err(Error::Corrupted("Invalid cached segment format".into()));
    }
    Ok(())
}

fn serialize_segment_format<S: Serializer>(
    format: &u32,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    validate_segment_format(*format).map_err(serde::ser::Error::custom)?;
    format.serialize(serializer)
}

fn deserialize_segment_format<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<u32, D::Error> {
    let format = u32::deserialize(deserializer)?;
    validate_segment_format(format).map_err(serde::de::Error::custom)?;
    Ok(format)
}

impl SegmentMeta {
    pub(in crate::core) fn validate_format(&self) -> Result<()> {
        validate_segment_format(self.format)
    }
}

/// Highest accepted segment of one device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::core) struct FrontierEntry {
    pub(in crate::core) seq: u64,
    pub(in crate::core) hash: [u8; 32],
    /// Highest segment whose records are applied; lower than `seq` while a
    /// multi-segment batch is incomplete.
    pub(in crate::core) applied_seq: u64,
    /// Wire bytes of this device's accepted segments through `seq`.
    /// Zero at a positive sequence means the anchored prefix's size is unknown.
    pub(in crate::core) total_bytes: u64,
}

/// Stored synchronization position with its originating author sequence.
pub(in crate::core) struct StoredSyncPosition {
    pub(in crate::core) seq: u64,
    pub(in crate::core) position: crate::core::index::SyncPosition,
}

/// Typed plaintext pack-location row; pack identity remains in the table key.
#[derive(PartialEq, Eq)]
pub(in crate::core) struct PackLocatorValue {
    pub(in crate::core) pack_length_bytes: u64,
    pub(in crate::core) offset_bytes: u64,
    pub(in crate::core) length_bytes: u64,
    /// Position of the unit's encryption in its pack's list.
    pub(in crate::core) group: u32,
}

impl PackLocatorValue {
    pub(in crate::core) fn validate(&self) -> Result<()> {
        if self.length_bytes == 0
            || self
                .offset_bytes
                .checked_add(self.length_bytes)
                .is_none_or(|end| end > self.pack_length_bytes)
        {
            return Err(Error::Corrupted("Invalid pack locator range".into()));
        }
        Ok(())
    }
}

/// Where one unit lies inside a remote pack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnitLocation {
    /// The pack object.
    pub pack: crate::core::index::ObjectName,
    /// Byte offset of the unit inside the pack.
    pub offset_bytes: u64,
    /// Ciphertext length of the unit.
    pub length_bytes: u64,
    /// How the unit's bytes in this pack are encrypted. Copies of one unit
    /// in different packs may use different schemes, epochs or subtrees.
    pub encryption: crate::core::index::UnitEncryption,
}

pub(in crate::core) fn pack_locator_key(unit: &[u8; 32], intern_id: u64) -> [u8; 40] {
    let mut key = [0; 40];
    key[..32].copy_from_slice(unit);
    key[32..].copy_from_slice(&intern_id.to_be_bytes());
    key
}

/// Which published packs count as locations of a unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocationRule {
    /// Every authenticated active pack.
    All,
    /// A reader: not the packs of the accepted plans of admitted anchors.
    Reader,
    /// A writer: not a pack any held fence names.
    Writer,
}

/// The authenticated active pack locations a rule admits, without acquiring
/// the vault lock.
pub(in crate::core) fn unit_locations(
    db: &KvDatabase,
    crypto: &LocalCrypto,
    unit: &[u8; 32],
    rule: LocationRule,
) -> Result<Vec<UnitLocation>> {
    let tx = ReadTx {
        txn: db
            .begin_read()
            .inspect(|_| {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::MetadataReadTransaction,
                    1,
                )
            })
            .map_err(db_error)?,
        crypto,
        roots: RootNames::Active,
        policy_authority: None,
        version_locations_ungrouped: false,
    };
    unit_locations_in(&tx, unit, rule)
}

/// [`unit_locations`] inside a read transaction the caller already holds.
pub(in crate::core) fn unit_locations_in(
    tx: &impl TxRead,
    unit: &[u8; 32],
    rule: LocationRule,
) -> Result<Vec<UnitLocation>> {
    let mut output = Vec::new();
    super::unit_index::visit_ranges(tx, unit, |intern_id, value| {
        let identity = super::pack_slots::identity(tx, intern_id)?;
        if value.pack_length_bytes != identity.length_bytes() {
            return Err(Error::Corrupted(
                "Pack locator identity length differs".into(),
            ));
        }
        let publication = super::pack_slots::publication(tx, identity)?;
        let locally_prepared = if publication.is_none() {
            let reservation =
                super::pack_slots::reservation(tx, identity.owner(), identity.slot())?;
            super::pack_slots::state(tx, reservation)? == 1
        } else {
            false
        };
        if publication.is_some_and(|(_, _, _, active)| active) || locally_prepared {
            let encryption = super::pack_slots::encryption_at(tx, intern_id, value.group)?;
            output.push(UnitLocation {
                pack: crate::core::index::ObjectName::pack_slot(identity),
                offset_bytes: value.offset_bytes,
                length_bytes: value.length_bytes,
                encryption,
            });
        }
        Ok(())
    })?;
    if rule != LocationRule::All && !output.is_empty() {
        match rule {
            LocationRule::All => unreachable!(),
            LocationRule::Reader => {
                // Multi-store read availability (`FORMAT.md §5.4`): never refuse a
                // physically present authenticated pack solely because it is marked
                // released or fenced. Try active (unfenced, unreleased) packs first
                // and keep fenced/released packs as fallback so lagging stores can
                // still serve intact physical packs.
                let fenced = super::anchor_locks::fenced_objects(tx)?;
                let mut active = Vec::with_capacity(output.len());
                let mut fallback = Vec::new();
                for location in output {
                    if super::anchor_locks::is_released(tx, &location.pack)?
                        || fenced.contains(&location.pack)
                    {
                        fallback.push(location);
                    } else {
                        active.push(location);
                    }
                }
                active.extend(fallback);
                output = active;
            }
            LocationRule::Writer => {
                let fenced = super::anchor_locks::fenced_objects(tx)?;
                output.retain(|location| !fenced.contains(&location.pack));
            }
        }
    }
    Ok(output)
}

pub(in crate::core) fn store_pack_key(
    store: &crate::core::index::StoreId,
    intern_id: u64,
) -> [u8; 24] {
    let mut key = [0; 24];
    key[..16].copy_from_slice(&store.0);
    key[16..].copy_from_slice(&intern_id.to_be_bytes());
    key
}

pub(in crate::core) fn segment_key(device: &DeviceId, seq: u64) -> [u8; 40] {
    let mut key = [0u8; 40];
    key[..32].copy_from_slice(&device.0);
    key[32..].copy_from_slice(&seq.to_be_bytes());
    key
}

pub(in crate::core) fn decode_segment_key(key: &[u8]) -> Result<(DeviceId, u64)> {
    if key.len() != 40 {
        return Err(Error::Corrupted("Invalid segment key".into()));
    }
    Ok((
        DeviceId(try_bytes_into(&key[..32])?),
        u64::from_be_bytes(try_bytes_into(&key[32..])?),
    ))
}

pub(super) const POOLED_SEGMENT_VERSIONS: &[u8] = b"\0pool-versions/v1";

fn encode<T: WireValue>(value: &T) -> Result<Zeroizing<Vec<u8>>> {
    value.encode_wire().map(Zeroizing::new)
}

fn decode<T: WireValue>(bytes: &[u8]) -> Result<T> {
    T::decode_wire(bytes)
}

// Only independently checked indexes use this layout. A key-only row can
// be inserted without the local key, so its caller must validate any authority
// it appears to grant against a value-bearing source.
fn key_only_value(table: Table, key: &[u8]) -> Option<Result<&'static [u8]>> {
    match table {
        Table::UnitRefs => Some(match key.get(32).filter(|_| key.len() == 69) {
            // LocalUnitReference.kind is protobuf field 1.
            Some(1) => Ok(&[0x08, 1]),
            Some(2) => Ok(&[0x08, 2]),
            _ => Err(Error::Corrupted(
                "Invalid content occurrence identity".into(),
            )),
        }),
        Table::LocalUnitRefs | Table::RetireDue | Table::UnpublishedProtection => Some(Ok(&[])),
        Table::Settings
            if key.starts_with(super::policy_candidates::VERSION_PREFIX)
                || key.starts_with(super::policy_candidates::DUE_PREFIX) =>
        {
            Some(Ok(&[]))
        }
        _ => None,
    }
}

fn decode_key_only_value<T: WireValue>(
    bytes: &[u8],
    stored: &[u8],
    maximum_bytes: usize,
) -> Result<T> {
    if !stored.is_empty() {
        return Err(Error::Corrupted("Key-only row value must be empty".into()));
    }
    if bytes.len() > maximum_bytes {
        return Err(Error::Corrupted(
            "Logical metadata value exceeds its reader budget".into(),
        ));
    }
    decode(bytes)
}

/// Read access shared by read and write transactions.
pub(in crate::core) trait TxRead: Sized {
    fn crypto(&self) -> &LocalCrypto;
    fn table_exists(&self, table: Table) -> Result<bool> {
        self.row_count(table).map(|_| true)
    }
    /// Expected policy authority captured with this database snapshot.
    fn policy_authority(&self) -> Option<[u8; 32]> {
        None
    }
    fn pending_policy(&self) -> Option<super::policy_order::Pending> {
        None
    }
    fn get_raw(&self, table: Table, key: &[u8]) -> Result<Option<Vec<u8>>>;
    /// Inspect physical size without copying a native value's body.
    fn raw_value_length(
        &self,
        table: Table,
        key: &[u8],
        maximum_bytes: usize,
    ) -> Result<Option<usize>> {
        Ok(self
            .get_raw_bounded(table, key, maximum_bytes)?
            .map(|v| v.len()))
    }
    /// Inspect only a fixed framing prefix without copying an unrelated body.
    fn get_raw_prefix(
        &self,
        table: Table,
        key: &[u8],
        prefix_bytes: usize,
    ) -> Result<Option<Vec<u8>>> {
        Ok(self.get_raw(table, key)?.map(|mut value| {
            value.truncate(prefix_bytes);
            value
        }))
    }
    /// Reject an oversized physical value before copying it out of redb.
    fn get_raw_bounded(
        &self,
        table: Table,
        key: &[u8],
        maximum_bytes: usize,
    ) -> Result<Option<Vec<u8>>> {
        self.get_raw_with_limit(table, key, maximum_bytes, true)
    }

    /// Return a value only when it fits the allowance of an optional point reader.
    fn get_raw_budgeted(
        &self,
        table: Table,
        key: &[u8],
        maximum_bytes: usize,
    ) -> Result<Option<Vec<u8>>> {
        self.get_raw_with_limit(table, key, maximum_bytes, false)
    }

    fn get_raw_with_limit(
        &self,
        table: Table,
        key: &[u8],
        maximum_bytes: usize,
        require_fit: bool,
    ) -> Result<Option<Vec<u8>>> {
        let value = self.get_raw(table, key)?;
        if value
            .as_ref()
            .is_some_and(|bytes| bytes.len() > maximum_bytes)
        {
            if require_fit {
                return Err(Error::Corrupted(
                    "Metadata value exceeds its physical limit".into(),
                ));
            }
            return Ok(None);
        }
        Ok(value)
    }
    /// Whether `Table::VersionIndex` stores 1 exact-key sealed row per VersionId
    /// (LSM-Tree mode) instead of 4-in-1 grouped rows (B-tree mode).
    fn version_locations_ungrouped(&self) -> bool {
        false
    }

    /// One physical reverse-location row which can contain the requested ID.
    fn version_location_predecessor(&self, key: &[u8; 32]) -> Result<Option<([u8; 32], Vec<u8>)>> {
        self.get_raw_bounded(
            Table::VersionIndex,
            key,
            super::version_location_group::MAX_BYTES,
        )
        .map(|value| value.map(|value| (*key, value)))
    }

    fn row_count(&self, table: Table) -> Result<u64>;
    /// One indexed boundary lookup, with no range cursor in native redb.
    /// Native implementations account its returned row as a metadata point row.
    #[allow(dead_code)]
    fn first_index_raw_bounded(
        &self,
        table: Table,
        key_maximum_bytes: usize,
        value_maximum_bytes: usize,
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        self.first_raw_bounded(table, &[], None, key_maximum_bytes, value_maximum_bytes)
    }
    /// Entries with `start <= key < end`, in key order, at most `limit`.
    fn range_raw(
        &self,
        table: Table,
        start: &[u8],
        end: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>>;

    /// First range row, rejecting oversized keys/values before copying from redb.
    fn first_raw_bounded(
        &self,
        table: Table,
        start: &[u8],
        end: Option<&[u8]>,
        key_maximum_bytes: usize,
        value_maximum_bytes: usize,
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let row = self.range_raw(table, start, end, 1)?.into_iter().next();
        if row.as_ref().is_some_and(|(key, value)| {
            key.len() > key_maximum_bytes || value.len() > value_maximum_bytes
        }) {
            return Err(Error::Corrupted(
                "Metadata range row exceeds its physical limit".into(),
            ));
        }
        Ok(row)
    }

    /// Bounded range rows; real redb implementations check before copying.
    fn range_raw_bounded(
        &self,
        table: Table,
        start: &[u8],
        end: Option<&[u8]>,
        limit: usize,
        key_maximum_bytes: usize,
        value_maximum_bytes: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let rows = self.range_raw(table, start, end, limit)?;
        if rows
            .iter()
            .any(|(k, v)| k.len() > key_maximum_bytes || v.len() > value_maximum_bytes)
        {
            return Err(Error::Corrupted(
                "Metadata range row exceeds its physical limit".into(),
            ));
        }
        Ok(rows)
    }

    /// Visit borrowed rows one at a time, without collecting serialized values.
    fn visit_raw(
        &self,
        table: Table,
        start: &[u8],
        end: Option<&[u8]>,
        visitor: impl FnMut(&[u8], &[u8]) -> Result<()>,
    ) -> Result<()>;

    /// Stop a borrowed range scan when the visitor returns false.
    fn visit_raw_while(
        &self,
        table: Table,
        start: &[u8],
        end: Option<&[u8]>,
        mut visitor: impl FnMut(&[u8], &[u8]) -> Result<bool>,
    ) -> Result<()> {
        let mut active = true;
        self.visit_raw(table, start, end, |key, value| {
            if active {
                active = visitor(key, value)?;
            }
            Ok(())
        })
    }

    /// Decrypt and visit one row at a time. No row collection is retained.
    fn visit_sealed<T: WireValue>(
        &self,
        table: Table,
        start: &[u8],
        end: Option<&[u8]>,
        mut visitor: impl FnMut(&[u8], T) -> Result<()>,
    ) -> Result<()> {
        self.visit_raw(table, start, end, |key, sealed| {
            visitor(key, self.open_sealed(table, key, sealed)?)
        })
    }

    /// The last entry with `start <= key <= end`, if any.
    fn last_raw(
        &self,
        table: Table,
        start: &[u8],
        end: &[u8],
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>>;

    fn get_plain<T: WireValue>(&self, table: Table, key: &[u8]) -> Result<Option<T>> {
        self.get_raw(table, key)?
            .map(|bytes| {
                if matches!(
                    table,
                    Table::Segments | Table::BootstrapSources | Table::AuthoritySegments
                ) {
                    decode(&bytes.encode_wire()?)
                } else {
                    decode(&bytes)
                }
            })
            .transpose()
    }

    fn get_sealed<T: WireValue>(&self, table: Table, key: &[u8]) -> Result<Option<T>> {
        self.get_sealed_bounded(table, key, usize::MAX)
    }

    /// Reject an oversized authenticated logical value before reading its pages.
    fn get_sealed_bounded<T: WireValue>(
        &self,
        table: Table,
        key: &[u8],
        maximum_bytes: usize,
    ) -> Result<Option<T>> {
        let Some(sealed) = self.get_raw_bounded(
            table,
            key,
            super::local_value_pages::LOCAL_VALUE_PAGE_BYTES + 128,
        )?
        else {
            return Ok(None);
        };
        if let Some(value) = key_only_value(table, key) {
            return decode_key_only_value(value?, &sealed, maximum_bytes).map(Some);
        }
        let plain =
            super::local_value_pages::read_bounded(self, table, key, &sealed, maximum_bytes)?;
        T::decode_wire_with_file(&plain, self.crypto().version_file()).map(Some)
    }

    fn open_sealed<T: WireValue>(&self, table: Table, key: &[u8], sealed: &[u8]) -> Result<T> {
        if let Some(value) = key_only_value(table, key) {
            return decode_key_only_value(value?, sealed, usize::MAX);
        }
        let plain = super::local_value_pages::read(self, table, key, sealed)?;
        T::decode_wire_with_file(&plain, self.crypto().version_file())
    }

    fn all_sealed<T: WireValue>(&self, table: Table) -> Result<Vec<(Vec<u8>, T)>> {
        self.range_raw(table, &[], None, usize::MAX)?
            .into_iter()
            .map(|(key, sealed)| {
                let value = self.open_sealed(table, &key, &sealed)?;
                Ok((key, value))
            })
            .collect()
    }

    fn file_state(&self, file: &FileId) -> Result<Option<FileState>> {
        Ok(super::entry_store::entry(self, file)?.map(|entry| entry.state))
    }

    fn retired(
        &self,
        id: &VersionId,
    ) -> Result<Option<crate::core::index::retirement::RetiredVersion>> {
        self.get_sealed(Table::RetiredVersions, &id.0)
    }

    fn version(&self, id: &VersionId) -> Result<Option<StoredVersion>> {
        super::entry_store::version(self, id, false)
    }

    #[cfg(test)]
    fn retained_version(&self, id: &VersionId) -> Result<Option<StoredVersion>> {
        super::entry_store::version(self, id, true)
    }

    fn all_versions(&self) -> Result<Vec<(Vec<u8>, StoredVersion)>> {
        let mut versions = Vec::new();
        self.visit_versions(|key, version| {
            versions.push((key.to_vec(), version));
            Ok(())
        })?;
        Ok(versions)
    }

    #[cfg(test)]
    fn original_versions(&self) -> Result<Vec<(Vec<u8>, StoredVersion)>> {
        let mut versions = Vec::new();
        super::entry_store::visit_versions(self, true, |key, version| {
            versions.push((key.to_vec(), version));
            Ok(())
        })?;
        Ok(versions)
    }

    fn visit_versions(
        &self,
        visitor: impl FnMut(&[u8], StoredVersion) -> Result<()>,
    ) -> Result<()> {
        super::entry_store::visit_versions(self, false, visitor)
    }

    fn all_file_states(&self) -> Result<Vec<(Vec<u8>, FileState)>> {
        let mut states = Vec::new();
        super::entry_store::visit(self, |key, entry| {
            states.push((key.to_vec(), entry.state));
            Ok(())
        })?;
        Ok(states)
    }

    fn path_entry(&self, path: &str) -> Result<Option<PathEntry>> {
        super::namespace_index::path_entry(self, path)
    }

    fn all_paths(&self) -> Result<Vec<(Vec<u8>, PathEntry)>> {
        super::namespace_index::all_paths(self)
    }

    fn visit_paths(&self, visitor: impl FnMut(&[u8], PathEntry) -> Result<()>) -> Result<()> {
        super::namespace_index::visit_paths(self, visitor)
    }

    fn segment_meta(&self, device: &DeviceId, seq: u64) -> Result<Option<SegmentMeta>> {
        let meta: Option<SegmentMeta> =
            self.get_plain(Table::SegmentMeta, &segment_key(device, seq))?;
        if let Some(meta) = &meta {
            meta.validate_format()?;
            if self.segment_hash(device, seq)? != Some(meta.hash) {
                return Err(Error::Corrupted(
                    "Segment metadata disagrees with permanent hash".into(),
                ));
            }
        }
        Ok(meta)
    }

    fn segment_hash(&self, device: &DeviceId, seq: u64) -> Result<Option<[u8; 32]>> {
        self.get_raw_bounded(Table::SegmentHashes, &segment_key(device, seq), 32)?
            .map(|bytes| crate::core::helpers::try_bytes_into(&bytes))
            .transpose()
    }

    fn index_events(&self) -> Result<Vec<(Vec<u8>, crate::core::index::apply::IndexEvent)>> {
        super::source_index::events(self)
    }

    fn frontier(&self, device: &DeviceId) -> Result<Option<FrontierEntry>> {
        self.get_plain(Table::SeenFrontier, &device.0)
    }

    fn all_frontiers(&self) -> Result<Vec<(DeviceId, FrontierEntry)>> {
        self.range_raw(Table::SeenFrontier, &[], None, usize::MAX)?
            .into_iter()
            .map(|(key, value)| Ok((DeviceId(try_bytes_into(&key)?), decode(&value)?)))
            .collect()
    }

    /// A device's newest published position and the seq that carried it.
    fn sync_position(
        &self,
        device: &DeviceId,
    ) -> Result<Option<(u64, crate::core::index::SyncPosition)>> {
        Ok(self
            .get_sealed::<StoredSyncPosition>(Table::SyncPositions, &device.0)?
            .map(|row| (row.seq, row.position)))
    }

    /// Version ids carried by one applied segment.
    fn seg_versions(&self, device: &DeviceId, seq: u64) -> Result<Vec<VersionId>> {
        let source = segment_key(device, seq);
        let Some(row) = self.get_raw_bounded(
            Table::SegVersions,
            &source,
            super::unpublished::SOURCE_RECORD_MAX_COUNT * 40 + 128,
        )?
        else {
            return Ok(Vec::new());
        };
        self.decode_seg_versions(&source, &row)
    }

    fn decode_seg_versions(&self, source: &[u8; 40], row: &[u8]) -> Result<Vec<VersionId>> {
        if row.len() > super::unpublished::SOURCE_RECORD_MAX_COUNT * 40 + 128 {
            return Err(Error::Corrupted(
                "Segment version row exceeds its physical limit".into(),
            ));
        }
        let Some(reference) = row.strip_prefix(POOLED_SEGMENT_VERSIONS) else {
            return decode(row);
        };
        if let Some(reference) =
            reference.strip_prefix(super::unpublished::NATIVE_VERSION_REFERENCE)
        {
            return super::unpublished::confirmed_versions_from_pool(self, source, reference);
        }
        let expected = self
            .crypto()
            .open(Table::SegVersions.name(), source, reference)?;
        let ids = super::checkpoint_contributions::segment_version_ids(self, source)?;
        if expected.get(..32) != Some(blake3::hash(&ids.encode_wire()?).as_bytes()) {
            return Err(Error::Corrupted(
                "Retained segment versions differ from accepted versions".into(),
            ));
        }
        let selection = &expected[32..];
        if selection.is_empty() {
            return Ok(ids);
        }
        if selection.len() != ids.len().div_ceil(8)
            || (!ids.len().is_multiple_of(8)
                && selection[selection.len() - 1] >> (ids.len() % 8) != 0)
        {
            return Err(Error::Corrupted(
                "Invalid retained segment version selection".into(),
            ));
        }
        Ok(ids
            .into_iter()
            .enumerate()
            .filter_map(|(index, id)| {
                (selection[index / 8] & (1 << (index % 8)) != 0).then_some(id)
            })
            .collect())
    }

    /// The highest seq at or below `seq` whose segment carries versions; 0 if none.
    fn last_version_seq(&self, device: &DeviceId, seq: u64) -> Result<u64> {
        if seq == 0 {
            return Ok(0);
        }
        let found = self.last_raw(
            Table::SegVersions,
            &segment_key(device, 1),
            &segment_key(device, seq),
        )?;
        match found {
            Some((key, _)) => Ok(decode_segment_key(&key)?.1),
            None => Ok(0),
        }
    }

    /// Seqs of `device`'s version segments in `(after, through]`, ascending.
    fn version_seqs(&self, device: &DeviceId, after: u64, through: u64) -> Result<Vec<u64>> {
        if through <= after {
            return Ok(Vec::new());
        }
        self.range_raw(
            Table::SegVersions,
            &segment_key(device, after + 1),
            Some(&segment_key(device, through.saturating_add(1))),
            usize::MAX,
        )?
        .into_iter()
        .map(|(key, _)| Ok(decode_segment_key(&key)?.1))
        .collect()
    }

    fn identity(&self) -> Result<Identity> {
        self.get_sealed(Table::Identity, b"device")?
            .ok_or_else(|| Error::Corrupted("Vault identity is missing".into()))
    }

    fn epoch_keys(&self) -> Result<Vec<(KeyEpoch, Zeroizing<[u8; 32]>)>> {
        self.range_raw(Table::EpochKeys, &[], None, usize::MAX)?
            .into_iter()
            .map(|(key, sealed)| {
                let plain = super::local_value_pages::read(self, Table::EpochKeys, &key, &sealed)?;
                let epoch = KeyEpoch(try_bytes_into(&key)?);
                let row = crate::core::wire::database::EpochKeyRow::decode_wire(&plain)?;
                if row.epoch != epoch {
                    return Err(Error::Corrupted("Epoch key table identity mismatch".into()));
                }
                Ok((epoch, row.key_secret))
            })
            .collect()
    }

    /// Index key of one stored epoch; opens a checkpoint proof carrier.
    fn proof_index_key(&self, epoch: KeyEpoch) -> Option<Zeroizing<[u8; 32]>> {
        self.epoch_keys()
            .ok()?
            .into_iter()
            .find(|(stored, _)| *stored == epoch)
            .map(|(_, key)| crate::core::index::segment::index_key(&key))
    }
}

pub(in crate::core) const CHECKPOINT_STAGE_PREFIX: &str = "checkpoint_stage_";

pub(in crate::core) fn closed_checkpoint_root_prefix(generation: u64) -> String {
    format!("checkpoint_closed_{generation}_")
}

#[derive(Clone, Copy)]
enum RootNames {
    Active,
    Inactive,
    Closed(u64),
}

impl RootNames {
    fn physical(self, logical: &str) -> Cow<'_, str> {
        match self {
            Self::Active => Cow::Borrowed(logical),
            Self::Inactive => Cow::Owned(format!("{CHECKPOINT_STAGE_PREFIX}{logical}")),
            Self::Closed(generation) => Cow::Owned(format!(
                "{}{logical}",
                closed_checkpoint_root_prefix(generation)
            )),
        }
    }

    fn logical(self, physical: &str) -> Option<&str> {
        match self {
            Self::Active => Some(physical),
            Self::Inactive => physical.strip_prefix(CHECKPOINT_STAGE_PREFIX),
            Self::Closed(generation) => {
                physical.strip_prefix(&closed_checkpoint_root_prefix(generation))
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(in crate::core) struct NativeRead<'a> {
    transaction: &'a KvReadTx,
    roots: RootNames,
}

impl<'a> From<&'a KvReadTx> for NativeRead<'a> {
    fn from(transaction: &'a KvReadTx) -> Self {
        Self {
            transaction,
            roots: RootNames::Active,
        }
    }
}

impl<'a> NativeRead<'a> {
    pub(in crate::core) fn open_table(
        &self,
        definition: TableDef<'_>,
    ) -> std::result::Result<KvReadTable<'a>, KvTableError> {
        let name = self.roots.physical(definition.name());
        self.transaction.open_table_by_name(&name)
    }

    pub(in crate::core) fn table_names(&self) -> Result<Vec<String>> {
        Ok(self
            .transaction
            .list_tables()
            .map_err(db_error)?
            .into_iter()
            .filter_map(|name| self.roots.logical(&name).map(str::to_owned))
            .collect())
    }
}

#[derive(Clone, Copy)]
pub(in crate::core) struct NativeWrite<'a> {
    transaction: &'a KvWriteTx,
    roots: RootNames,
}

impl<'a> From<&'a KvWriteTx> for NativeWrite<'a> {
    fn from(transaction: &'a KvWriteTx) -> Self {
        Self {
            transaction,
            roots: RootNames::Active,
        }
    }
}

impl<'a> NativeWrite<'a> {
    pub(in crate::core) fn open_table(
        &self,
        definition: TableDef<'_>,
    ) -> std::result::Result<KvWriteTable<'a>, KvTableError> {
        let name = self.roots.physical(definition.name());
        self.transaction.open_table_by_name(&name)
    }

    pub(in crate::core) fn table_names(&self) -> Result<Vec<String>> {
        Ok(self
            .transaction
            .list_tables()
            .map_err(db_error)?
            .into_iter()
            .filter_map(|name| self.roots.logical(&name).map(str::to_owned))
            .collect())
    }

    pub(in crate::core) fn rename_table(
        &self,
        from: TableDef<'_>,
        to: TableDef<'_>,
    ) -> std::result::Result<(), KvTableError> {
        let from_name = self.roots.physical(from.name());
        let to_name = self.roots.physical(to.name());
        self.transaction.rename_table(&from_name, &to_name)
    }

    pub(in crate::core) fn delete_table(
        &self,
        table: TableDef<'_>,
    ) -> std::result::Result<bool, KvTableError> {
        let name = self.roots.physical(table.name());
        self.transaction.delete_table(&name)
    }
}

/// A read snapshot.
pub(in crate::core) struct ReadTx<'a> {
    txn: KvReadTx,
    roots: RootNames,
    crypto: &'a LocalCrypto,
    policy_authority: Option<[u8; 32]>,
    version_locations_ungrouped: bool,
}

impl ReadTx<'_> {
    pub(in crate::core) fn has_local_unit_protection(&self, hash: &[u8; 32]) -> Result<bool> {
        super::cas::read_protection_count(self.native(), hash).map(|count| count != 0)
    }
}

impl<'a> ReadTx<'a> {
    /// Audit-only read snapshot with the same restricted crypto as its writer.
    pub(in crate::core) fn audit_transaction(txn: KvReadTx, crypto: &'a LocalCrypto) -> Self {
        Self {
            txn,
            roots: RootNames::Active,
            crypto,
            policy_authority: None,
            version_locations_ungrouped: false,
        }
    }
    /// Native roots from this exact authenticated snapshot, for local generation checks.
    pub(in crate::core) fn native(&self) -> NativeRead<'_> {
        NativeRead {
            transaction: &self.txn,
            roots: self.roots,
        }
    }

    fn pending_policy_view(&self) -> Option<super::policy_order::Pending> {
        None
    }
}

#[derive(Default)]
pub(super) struct GroupCommitCoordinator {
    pub(super) state: std::sync::Mutex<GroupCommitState>,
    pub(super) condvar: std::sync::Condvar,
    checkpoint_authority_revision: std::sync::atomic::AtomicU64,
    write_generation: std::sync::atomic::AtomicU64,
}

#[derive(Default)]
pub(super) struct GroupCommitState {
    pub(super) current_epoch: u64,
    pub(super) persisted_epoch: u64,
    pub(super) barrier_in_flight: bool,
    pub(super) waiters: usize,
}

/// One atomic write.
pub(in crate::core) struct WriteTx<'a> {
    txn: KvWriteTx,
    roots: RootNames,
    // The write transaction is released before the shared mutation coordinator.
    _mutation: Option<std::sync::MutexGuard<'a, ()>>,
    crypto: &'a LocalCrypto,
    policy_authority: Option<[u8; 32]>,
    policy_authority_state: Option<&'a std::sync::RwLock<Option<[u8; 32]>>>,
    publish_policy_authority: bool,
    pub(super) policy_state: std::cell::RefCell<Option<super::policy_order::WriterState>>,
    pub(super) policy_admissions: std::cell::Cell<u32>,
    audit_database_identity: usize,
    audit_dirty: std::cell::Cell<bool>,
    audit_facts: std::cell::RefCell<Vec<crate::core::audit::scope::AuditFact>>,
    publication_replay: std::cell::Cell<bool>,
    retirement_proof_revision: std::cell::Cell<Option<u64>>,
    retirement_log_stage: std::cell::Cell<Option<(DeviceId, u64)>>,
    reference_source_changes: std::cell::Cell<u64>,
    content_expiry_changed: std::cell::Cell<bool>,
    checkpoint_authority_changed: std::cell::Cell<bool>,
    ephemeral: bool,
    group_commit: Option<Arc<GroupCommitCoordinator>>,
    mutation_mutex: Option<Arc<std::sync::Mutex<()>>>,
    db_handle: Option<Arc<KvDatabase>>,
    version_locations_ungrouped: bool,
    #[cfg(feature = "work-metrics")]
    touched_tables: std::cell::RefCell<std::collections::BTreeSet<&'static str>>,
}

macro_rules! impl_read {
    ($ty:ident, $write:literal) => {
        impl TxRead for $ty<'_> {
            fn crypto(&self) -> &LocalCrypto {
                self.crypto
            }

            fn table_exists(&self, table: Table) -> Result<bool> {
                if table == Table::CheckpointMergedOriginals {
                    let pool = self.native().open_table(ORIGINAL_POOL).map_err(db_error)?;
                    return merged_pool_count(&pool).map(|count| count.is_some());
                }
                let definition = table.definition();
                let physical = self.roots.physical(definition.name());
                Ok(self
                    .txn
                    .list_tables()
                    .map_err(db_error)?
                    .iter()
                    .any(|found| found == physical.as_ref()))
            }

            fn policy_authority(&self) -> Option<[u8; 32]> {
                self.policy_authority
            }

            fn pending_policy(&self) -> Option<super::policy_order::Pending> {
                self.pending_policy_view()
            }

            fn get_raw(&self, table: Table, key: &[u8]) -> Result<Option<Vec<u8>>> {
                self.get_raw_bounded(table, key, usize::MAX)
            }

            fn raw_value_length(
                &self,
                table: Table,
                key: &[u8],
                maximum_bytes: usize,
            ) -> Result<Option<usize>> {
                let opened = self
                    .native()
                    .open_table(table.definition())
                    .map_err(db_error)?;
                if table.pool_prefix().is_some() {
                    let length = with_pooled_member(&opened, self.crypto, table, key, <[u8]>::len)?;
                    crate::core::work_metrics::metadata_point(length.is_some());
                    return length
                        .map(|length| {
                            crate::core::work_metrics::metadata_value_prefix(0, length);
                            if length > maximum_bytes {
                                return Err(Error::Corrupted(
                                    "Metadata value exceeds its physical limit".into(),
                                ));
                            }
                            Ok(length)
                        })
                        .transpose();
                }
                let row = opened
                    .get(table.storage_key(key).as_ref())
                    .map_err(db_error)?;
                crate::core::work_metrics::metadata_point(row.is_some());
                row.map(|value| {
                    let length = value.value().len();
                    crate::core::work_metrics::metadata_value_prefix(0, length);
                    if length > maximum_bytes {
                        return Err(Error::Corrupted(
                            "Metadata value exceeds its physical limit".into(),
                        ));
                    }
                    Ok(length)
                })
                .transpose()
            }

            fn get_raw_prefix(
                &self,
                table: Table,
                key: &[u8],
                prefix_bytes: usize,
            ) -> Result<Option<Vec<u8>>> {
                let opened = self
                    .native()
                    .open_table(table.definition())
                    .map_err(db_error)?;
                if table.pool_prefix().is_some() {
                    let value = with_pooled_member(&opened, self.crypto, table, key, |value| {
                        let prefix = &value[..value.len().min(prefix_bytes)];
                        crate::core::work_metrics::metadata_value_prefix(prefix.len(), value.len());
                        prefix.to_vec()
                    })?;
                    crate::core::work_metrics::metadata_point(value.is_some());
                    return Ok(value);
                }
                let value = opened
                    .get(table.storage_key(key).as_ref())
                    .inspect(|row| crate::core::work_metrics::metadata_point(row.is_some()))
                    .map_err(db_error)?;
                Ok(value.map(|row| {
                    let bytes = row.value();
                    let prefix = &bytes[..bytes.len().min(prefix_bytes)];
                    crate::core::work_metrics::metadata_value_prefix(prefix.len(), bytes.len());
                    prefix.to_vec()
                }))
            }

            fn get_raw_with_limit(
                &self,
                table: Table,
                key: &[u8],
                maximum_bytes: usize,
                require_fit: bool,
            ) -> Result<Option<Vec<u8>>> {
                let opened = self
                    .native()
                    .open_table(table.definition())
                    .map_err(db_error)?;
                let read = |bytes: &[u8]| {
                    if bytes.len() > maximum_bytes {
                        crate::core::work_metrics::metadata_value_prefix(0, bytes.len());
                        if require_fit {
                            return Err(Error::Corrupted(
                                "Metadata value exceeds its physical limit".into(),
                            ));
                        }
                        return Ok(None);
                    }
                    crate::core::work_metrics::metadata_value(bytes.len());
                    Ok(Some(bytes.to_vec()))
                };
                let value = if table.pool_prefix().is_some() {
                    with_pooled_member(&opened, self.crypto, table, key, read)?
                } else {
                    opened
                        .get(table.storage_key(key).as_ref())
                        .map_err(db_error)?
                        .map(|row| read(row.value()))
                };
                crate::core::work_metrics::metadata_point(value.is_some());
                Ok(value.transpose()?.flatten())
            }

            fn version_locations_ungrouped(&self) -> bool {
                self.version_locations_ungrouped
            }

            fn version_location_predecessor(
                &self,
                key: &[u8; 32],
            ) -> Result<Option<super::version_location_group::PhysicalRow>> {
                let table = self
                    .native()
                    .open_table(Table::VersionIndex.definition())
                    .map_err(db_error)?;
                let row = if self.version_locations_ungrouped {
                    // Exact-key point lookup: hits LSM-Tree Bloom filters directly.
                    match table.get(key.as_slice()).map_err(db_error)? {
                        Some(bytes) => {
                            let slice = bytes.value();
                            if slice.len() > super::version_location_group::MAX_BYTES {
                                return Err(Error::Corrupted(
                                    "Version location exceeds its physical limit".into(),
                                ));
                            }
                            Some((*key, slice.to_vec()))
                        }
                        None => None,
                    }
                } else {
                    super::version_location_group::predecessor(&table, key)?
                };
                crate::core::work_metrics::metadata_point(row.is_some());
                if let Some((_, value)) = &row {
                    crate::core::work_metrics::metadata_value(value.len());
                }
                Ok(row)
            }

            fn row_count(&self, table: Table) -> Result<u64> {
                let opened = self
                    .native()
                    .open_table(table.definition())
                    .map_err(db_error)?;
                let total = opened.len().map_err(db_error)?;
                match table {
                    Table::CheckpointMergedOriginals => {
                        Ok(merged_pool_count(&opened)?.unwrap_or(0))
                    }
                    Table::CheckpointContributions => {
                        let count = merged_pool_count(&opened)?;
                        let groups = pool_group_counts(&opened)?;
                        let [admitted, merged] = groups.unwrap_or_default();
                        total
                            .checked_add(admitted)
                            .and_then(|rows| rows.checked_add(merged))
                            .and_then(|rows| rows.checked_sub(u64::from(groups.is_some())))
                            .and_then(|rows| rows.checked_sub(count.unwrap_or(0)))
                            .and_then(|rows| rows.checked_sub(u64::from(count.is_some())))
                            .ok_or_else(|| Error::Corrupted("Original pool count differs".into()))
                    }
                    _ => Ok(total),
                }
            }

            fn first_index_raw_bounded(
                &self,
                table: Table,
                key_maximum_bytes: usize,
                value_maximum_bytes: usize,
            ) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
                if table.pool_prefix().is_some() {
                    return self.first_raw_bounded(
                        table,
                        &[],
                        None,
                        key_maximum_bytes,
                        value_maximum_bytes,
                    );
                }
                let opened = self
                    .native()
                    .open_table(table.definition())
                    .map_err(db_error)?;
                let row = opened
                    .first()
                    .inspect(|row| crate::core::work_metrics::metadata_point(row.is_some()))
                    .map_err(db_error)?;
                row.map(|(key, value)| {
                    if table.logical_key(key.value())?.len() > key_maximum_bytes
                        || value.value().len() > value_maximum_bytes
                    {
                        crate::core::work_metrics::metadata_value_prefix(0, value.value().len());
                        return Err(Error::Corrupted(
                            "Metadata index boundary exceeds its physical limit".into(),
                        ));
                    }
                    crate::core::work_metrics::metadata_value(value.value().len());
                    Ok((
                        table.logical_key(key.value())?.to_vec(),
                        value.value().to_vec(),
                    ))
                })
                .transpose()
            }

            fn range_raw(
                &self,
                table: Table,
                start: &[u8],
                end: Option<&[u8]>,
                limit: usize,
            ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
                if table.pool_prefix().is_some() {
                    return self.range_raw_bounded(
                        table,
                        start,
                        end,
                        limit,
                        usize::MAX,
                        usize::MAX,
                    );
                }
                let opened = self
                    .native()
                    .open_table(table.definition())
                    .map_err(db_error)?;
                let mut output = Vec::new();
                let (start, end) = table.storage_bounds(start, end);
                let iterator = match end.as_deref() {
                    Some(end) => opened.range(start.as_ref()..end).map_err(db_error)?,
                    None => opened.range(start.as_ref()..).map_err(db_error)?,
                };
                for item in iterator {
                    crate::core::work_metrics::record(
                        crate::core::work_metrics::Counter::MetadataScanRow,
                        1,
                    );
                    crate::core::performance::metadata_scans::row(table);
                    if output.len() >= limit {
                        break;
                    }
                    let (key, value) = item.map_err(db_error)?;
                    crate::core::work_metrics::metadata_value(value.value().len());
                    crate::core::performance::metadata_scans::value(table, value.value().len());
                    output.push((
                        table.logical_key(key.value())?.to_vec(),
                        value.value().to_vec(),
                    ));
                }
                Ok(output)
            }

            fn first_raw_bounded(
                &self,
                table: Table,
                start: &[u8],
                end: Option<&[u8]>,
                key_maximum_bytes: usize,
                value_maximum_bytes: usize,
            ) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
                if table.pool_prefix().is_some() {
                    return Ok(self
                        .range_raw_bounded(
                            table,
                            start,
                            end,
                            1,
                            key_maximum_bytes,
                            value_maximum_bytes,
                        )?
                        .pop());
                }
                let opened = self
                    .native()
                    .open_table(table.definition())
                    .map_err(db_error)?;
                let (start, end) = table.storage_bounds(start, end);
                let mut iterator = match end.as_deref() {
                    Some(end) => opened.range(start.as_ref()..end).map_err(db_error)?,
                    None => opened.range(start.as_ref()..).map_err(db_error)?,
                };
                iterator
                    .next()
                    .map(|item| {
                        crate::core::work_metrics::record(
                            crate::core::work_metrics::Counter::MetadataScanRow,
                            1,
                        );
                        crate::core::performance::metadata_scans::row(table);
                        let (key, value) = item.map_err(db_error)?;
                        if table.logical_key(key.value())?.len() > key_maximum_bytes
                            || value.value().len() > value_maximum_bytes
                        {
                            crate::core::work_metrics::metadata_value_prefix(
                                0,
                                value.value().len(),
                            );
                            return Err(Error::Corrupted(
                                "Metadata range row exceeds its physical limit".into(),
                            ));
                        }
                        crate::core::work_metrics::metadata_value(value.value().len());
                        crate::core::performance::metadata_scans::value(table, value.value().len());
                        Ok((
                            table.logical_key(key.value())?.to_vec(),
                            value.value().to_vec(),
                        ))
                    })
                    .transpose()
            }

            fn range_raw_bounded(
                &self,
                table: Table,
                start: &[u8],
                end: Option<&[u8]>,
                limit: usize,
                key_maximum_bytes: usize,
                value_maximum_bytes: usize,
            ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
                let opened = self
                    .native()
                    .open_table(table.definition())
                    .map_err(db_error)?;
                if table.pool_prefix().is_some() {
                    let mut rows = Vec::new();
                    if limit == 0 {
                        return Ok(rows);
                    }
                    visit_pooled_rows(&opened, self.crypto, table, start, end, |key, value| {
                        if key.len() > key_maximum_bytes || value.len() > value_maximum_bytes {
                            crate::core::work_metrics::metadata_value_prefix(0, value.len());
                            return Err(Error::Corrupted(
                                "Metadata range row exceeds its physical limit".into(),
                            ));
                        }
                        track_pool_scan(table, value.len());
                        rows.push((key.to_vec(), value.to_vec()));
                        Ok(rows.len() < limit)
                    })?;
                    return Ok(rows);
                }
                let (start, end) = table.storage_bounds(start, end);
                let iterator = match end.as_deref() {
                    Some(end) => opened.range(start.as_ref()..end).map_err(db_error)?,
                    None => opened.range(start.as_ref()..).map_err(db_error)?,
                };
                let mut rows = Vec::new();
                for item in iterator.take(limit) {
                    crate::core::work_metrics::record(
                        crate::core::work_metrics::Counter::MetadataScanRow,
                        1,
                    );
                    crate::core::performance::metadata_scans::row(table);
                    let (key, value) = item.map_err(db_error)?;
                    if table.logical_key(key.value())?.len() > key_maximum_bytes
                        || value.value().len() > value_maximum_bytes
                    {
                        crate::core::work_metrics::metadata_value_prefix(0, value.value().len());
                        return Err(Error::Corrupted(
                            "Metadata range row exceeds its physical limit".into(),
                        ));
                    }
                    crate::core::work_metrics::metadata_value(value.value().len());
                    crate::core::performance::metadata_scans::value(table, value.value().len());
                    rows.push((
                        table.logical_key(key.value())?.to_vec(),
                        value.value().to_vec(),
                    ));
                }
                Ok(rows)
            }

            fn last_raw(
                &self,
                table: Table,
                start: &[u8],
                end: &[u8],
            ) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
                let opened = self
                    .native()
                    .open_table(table.definition())
                    .map_err(db_error)?;
                if table.pool_prefix().is_some() {
                    use super::checkpoint_pool_group as group;
                    let earlier = pooled_position(&opened, table, start)?
                        .filter(|(_, sealed)| sealed.starts_with(group::SEALED_GROUP))
                        .map(|(position, _)| position);
                    let lower = table.storage_key(earlier.as_deref().unwrap_or(start));
                    let upper = table.storage_key(end);
                    let Some(row) = opened
                        .range(lower.as_ref()..=upper.as_ref())
                        .map_err(db_error)?
                        .next_back()
                    else {
                        return Ok(None);
                    };
                    let (position, value) = row.map_err(db_error)?;
                    let first = table.logical_key(position.value())?;
                    let sealed = value.value();
                    if !sealed.starts_with(group::SEALED_GROUP) {
                        if sealed.starts_with(group::SEALED_MEMBER) {
                            return Err(Error::Corrupted(
                                "Stored original pool member envelope".into(),
                            ));
                        }
                        track_pool_scan(table, sealed.len());
                        return Ok(Some((first.to_vec(), sealed.to_vec())));
                    }
                    let members = group::open(self.crypto, table.name(), first, sealed)?;
                    let mut last = None;
                    for member in members.members() {
                        let position = [&first[..40], member?.suffix].concat();
                        if position.as_slice() > end {
                            break;
                        }
                        if position.as_slice() >= start {
                            last = Some(position);
                        }
                    }
                    return last
                        .map(|position| {
                            let envelope = group::member_envelope(first, sealed)?;
                            track_pool_scan(table, envelope.len());
                            Ok((position, envelope))
                        })
                        .transpose();
                }
                let start = table.storage_key(start);
                let end = table.storage_key(end);
                let mut iterator = opened
                    .range(start.as_ref()..=end.as_ref())
                    .map_err(db_error)?;
                let last = match iterator.next_back() {
                    Some(item) => {
                        crate::core::work_metrics::record(
                            crate::core::work_metrics::Counter::MetadataScanRow,
                            1,
                        );
                        crate::core::performance::metadata_scans::row(table);
                        let (key, value) = item.map_err(db_error)?;
                        crate::core::work_metrics::metadata_value(value.value().len());
                        crate::core::performance::metadata_scans::value(table, value.value().len());
                        Some((
                            table.logical_key(key.value())?.to_vec(),
                            value.value().to_vec(),
                        ))
                    }
                    None => None,
                };
                Ok(last)
            }

            fn visit_raw(
                &self,
                table: Table,
                start: &[u8],
                end: Option<&[u8]>,
                mut visitor: impl FnMut(&[u8], &[u8]) -> Result<()>,
            ) -> Result<()> {
                self.visit_raw_while(table, start, end, |key, value| {
                    visitor(key, value)?;
                    Ok(true)
                })
            }

            fn visit_raw_while(
                &self,
                table: Table,
                start: &[u8],
                end: Option<&[u8]>,
                mut visitor: impl FnMut(&[u8], &[u8]) -> Result<bool>,
            ) -> Result<()> {
                #[cfg(test)]
                if table == Table::AuthorIndex && start.is_empty() && end.is_none() {
                    AUTHOR_SCANS.with(|counter| counter.set(counter.get() + 1));
                }
                if $write && table.pool_prefix().is_some() {
                    // A visitor may resolve a descriptor or body in the other
                    // range. redb writers cannot open this root twice at once.
                    let maximum = match table {
                        Table::CheckpointContributions => {
                            super::checkpoint_contributions::MAX_BYTES
                        }
                        _ => super::local_value_pages::LOCAL_VALUE_PAGE_BYTES + 128,
                    };
                    let mut seek = start.to_vec();
                    while let Some((key, value)) =
                        self.first_raw_bounded(table, &seek, end, 4096, maximum)?
                    {
                        if !visitor(&key, &value)? {
                            break;
                        }
                        seek = key;
                        seek.push(0);
                    }
                    return Ok(());
                }
                let opened = self
                    .native()
                    .open_table(table.definition())
                    .map_err(db_error)?;
                if table.pool_prefix().is_some() {
                    return visit_pooled_rows(
                        &opened,
                        self.crypto,
                        table,
                        start,
                        end,
                        |key, value| {
                            crate::core::cancellation::check()?;
                            track_pool_scan(table, value.len());
                            visitor(key, value)
                        },
                    );
                }
                let (start, end) = table.storage_bounds(start, end);
                let iterator = match end.as_deref() {
                    Some(end) => opened.range(start.as_ref()..end).map_err(db_error)?,
                    None => opened.range(start.as_ref()..).map_err(db_error)?,
                };
                for item in iterator {
                    crate::core::cancellation::check()?;
                    crate::core::work_metrics::record(
                        crate::core::work_metrics::Counter::MetadataScanRow,
                        1,
                    );
                    crate::core::performance::metadata_scans::row(table);
                    let (key, value) = item.map_err(db_error)?;
                    crate::core::work_metrics::metadata_value(value.value().len());
                    crate::core::performance::metadata_scans::value(table, value.value().len());
                    if !visitor(table.logical_key(key.value())?, value.value())? {
                        break;
                    }
                }
                Ok(())
            }
        }
    };
}

impl_read!(ReadTx, false);
impl_read!(WriteTx, true);

impl<'a> WriteTx<'a> {
    fn native(&self) -> NativeWrite<'_> {
        NativeWrite {
            transaction: &self.txn,
            roots: self.roots,
        }
    }

    fn advance_retirement_revision(&self, table: Table, key: &[u8], remove: bool) -> Result<()> {
        if let Some((author, sequence)) = self.retirement_log_stage.get() {
            let allowed = match table {
                Table::Segments | Table::SegmentMeta | Table::SegmentHashes => {
                    key == segment_key(&author, sequence)
                }
                Table::SeenFrontier => key == author.0,
                Table::Settings => super::source_clocks::is_clock_key_for(key, author, sequence),
                _ => false,
            };
            if remove || !allowed {
                return Err(Error::Corrupted(
                    "Unexpected source mutation during retirement log staging".into(),
                ));
            }
        }
        if let Some(revision) = self.retirement_proof_revision.get() {
            self.retirement_proof_revision.set(Some(
                revision.checked_add(1).ok_or_else(|| {
                    Error::Corrupted("Retirement writer revision overflow".into())
                })?,
            ));
        }
        Ok(())
    }
    /// Borrow the coordinated writer for content publication in this transaction.
    pub(super) fn content_transaction(&self, database: &Arc<KvDatabase>) -> Result<&KvWriteTx> {
        if self._mutation.is_none()
            || self.audit_database_identity != Arc::as_ptr(database) as usize
        {
            return Err(Error::InvalidConfig(
                "Content publication requires the owning metadata transaction".into(),
            ));
        }
        self.coordinated_transaction()?;
        Ok(&self.txn)
    }

    pub(in crate::core) fn coordinated_transaction(&self) -> Result<NativeWrite<'_>> {
        if self.retirement_proof_revision.get().is_some() {
            return Err(Error::InvalidConfig(
                "Raw transaction access cannot cross a validated retirement publication".into(),
            ));
        }
        if self._mutation.is_none() {
            return Err(Error::InvalidConfig(
                "Content ownership requires a coordinated metadata writer".into(),
            ));
        }
        // A raw writer can replace checkpoint roots and bypass point mutation hooks.
        self.checkpoint_authority_changed.set(true);
        self.content_expiry_changed.set(true);
        Ok(self.native())
    }

    /// Seek the next logical carrier without copying its original body.
    pub(super) fn next_merged_original_key(&self, after: &[u8]) -> Result<Option<Vec<u8>>> {
        let table = Table::CheckpointMergedOriginals;
        let opened = self
            .coordinated_transaction()?
            .open_table(table.definition())
            .map_err(db_error)?;
        let mut seek = after.to_vec();
        if !seek.is_empty() {
            seek.push(0);
        }
        let mut found = None;
        visit_pooled_rows(&opened, self.crypto, table, &seek, None, |key, _| {
            if key.len() != 44 {
                return Err(Error::Corrupted("Invalid merged original position".into()));
            }
            found = Some(key.to_vec());
            Ok(false)
        })?;
        Ok(found)
    }

    pub(in crate::core) fn audit_transaction(txn: KvWriteTx, crypto: &'a LocalCrypto) -> Self {
        Self {
            txn,
            roots: RootNames::Active,
            _mutation: None,
            crypto,
            policy_authority: None,
            policy_authority_state: None,
            publish_policy_authority: false,
            policy_state: std::cell::RefCell::new(None),
            policy_admissions: std::cell::Cell::new(0),
            audit_database_identity: 0,
            audit_dirty: std::cell::Cell::new(false),
            audit_facts: std::cell::RefCell::new(Vec::new()),
            publication_replay: std::cell::Cell::new(false),
            retirement_proof_revision: std::cell::Cell::new(None),
            retirement_log_stage: std::cell::Cell::new(None),
            reference_source_changes: std::cell::Cell::new(0),
            content_expiry_changed: std::cell::Cell::new(false),
            checkpoint_authority_changed: std::cell::Cell::new(false),
            ephemeral: false,
            group_commit: None,
            mutation_mutex: None,
            db_handle: None,
            version_locations_ungrouped: false,
            #[cfg(feature = "work-metrics")]
            touched_tables: Default::default(),
        }
    }
    pub(in crate::core) fn commit_audit(self) -> Result<()> {
        #[cfg(feature = "work-metrics")]
        let tables = self.touched_tables.into_inner();
        timed(RedbCommitDuration, || self.txn.commit()).map_err(db_error)?;
        crate::core::work_metrics::record(crate::core::work_metrics::Counter::AuditCommit, 1);
        #[cfg(feature = "work-metrics")]
        Self::record_tables(&tables);
        Ok(())
    }

    #[cfg(feature = "work-metrics")]
    fn record_tables(tables: &std::collections::BTreeSet<&'static str>) {
        crate::core::work_metrics::record(
            crate::core::work_metrics::Counter::MetadataTablesTouched,
            tables.len() as u64,
        );
        tracing::debug!(metadata_tables_touched_count = tables.len(), tables = ?tables, "Committed metadata table touches");
    }

    pub(super) fn initialize_original_carriers(&self) -> Result<()> {
        let mut pool = self
            .coordinated_transaction()?
            .open_table(ORIGINAL_POOL)
            .map_err(db_error)?;
        if merged_pool_count(&pool)?.is_none() {
            pool.insert(MERGED_POOL_COUNT, 0u64.to_be_bytes().as_slice())
                .map_err(db_error)?;
        }
        Ok(())
    }

    /// Copy only a physical suffix for bounded equality probes.
    pub(super) fn raw_value_suffix(
        &self,
        table: Table,
        key: &[u8],
        suffix_bytes: usize,
    ) -> Result<Option<Vec<u8>>> {
        let opened = self
            .native()
            .open_table(table.definition())
            .map_err(db_error)?;
        if table.pool_prefix().is_some() {
            let value = with_pooled_member(&opened, self.crypto, table, key, |value| {
                let suffix = &value[value.len().saturating_sub(suffix_bytes)..];
                crate::core::work_metrics::metadata_value_prefix(suffix.len(), value.len());
                suffix.to_vec()
            })?;
            crate::core::work_metrics::metadata_point(value.is_some());
            return Ok(value);
        }
        let value = opened
            .get(table.storage_key(key).as_ref())
            .map_err(db_error)?;
        crate::core::work_metrics::metadata_point(value.is_some());
        Ok(value.map(|row| {
            let bytes = row.value();
            let suffix = &bytes[bytes.len().saturating_sub(suffix_bytes)..];
            crate::core::work_metrics::metadata_value_prefix(suffix.len(), bytes.len());
            suffix.to_vec()
        }))
    }

    /// Signing an already committed local tail must not repeat business facts.
    pub(in crate::core) fn publication_replay<T>(
        &self,
        operation: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let previous = self.publication_replay.replace(true);
        let dirty = self.audit_dirty.get();
        let result = operation();
        self.audit_dirty.set(dirty);
        self.publication_replay.set(previous);
        result
    }

    /// The writes so far are local bookkeeping and must not count as an audited commit.
    pub(in crate::core) fn discard_audit_dirty(&self) {
        self.audit_dirty.set(false);
    }

    pub(in crate::core) fn audit_fact(
        &self,
        file: Option<FileId>,
        version: Option<VersionId>,
        size: Option<u64>,
        local_only: Option<bool>,
        content: bool,
    ) -> Result<()> {
        if self.audit_database_identity != 0 && !self.publication_replay.get() {
            crate::core::audit::scope::collect_fact(
                self.audit_database_identity,
                &mut self.audit_facts.borrow_mut(),
                crate::core::audit::scope::AuditFact {
                    file,
                    version,
                    size,
                    local_only,
                    content,
                },
            )?;
        }
        Ok(())
    }
    pub(super) fn note_reference_source_change(&self) -> Result<()> {
        self.reference_source_changes.set(
            self.reference_source_changes
                .get()
                .checked_add(1)
                .ok_or_else(|| Error::Corrupted("Reference source change count overflow".into()))?,
        );
        Ok(())
    }

    pub(in crate::core) fn put_raw(&self, table: Table, key: &[u8], value: &[u8]) -> Result<()> {
        let unchanged = {
            let opened = self
                .native()
                .open_table(table.definition())
                .map_err(db_error)?;
            let is_same = match opened
                .get(table.storage_key(key).as_ref())
                .map_err(db_error)?
            {
                Some(existing) => existing.value() == value,
                None => false,
            };
            is_same
        };
        if unchanged {
            return Ok(());
        }
        let old = super::local_value_pages::owned_pages(self, table, key)?;
        self.insert_raw(table, key, value)?;
        for page in old {
            self.delete_raw(Table::LocalValuePages, &page)?;
        }
        Ok(())
    }

    pub(super) fn insert_raw(&self, table: Table, key: &[u8], value: &[u8]) -> Result<()> {
        let mut opened = self
            .native()
            .open_table(table.definition())
            .map_err(db_error)?;
        let stored = table.storage_key(key);
        let (exists, matches) = if table.pool_prefix().is_some() {
            let prior = with_pooled_member(&opened, self.crypto, table, key, |old| old == value)?;
            (prior.is_some(), prior == Some(true))
        } else {
            let prior = opened.get(stored.as_ref()).map_err(db_error)?;
            (
                prior.is_some(),
                prior.is_some_and(|prior| prior.value() == value),
            )
        };
        if matches {
            return Ok(());
        }
        let member_seal = if table.pool_prefix().is_some()
            && value.starts_with(super::checkpoint_pool_group::SEALED_MEMBER)
        {
            // A logical pool reader can hand the writer a member view of a
            // group. Bind the copied body to the destination logical key.
            let body = self.crypto.open(table.name(), key, value)?;
            Some(self.crypto.seal(table.name(), key, &body)?)
        } else {
            None
        };
        let value = member_seal.as_deref().unwrap_or(value);
        let new_carrier = table == Table::CheckpointMergedOriginals && !exists;
        self.advance_retirement_revision(table, key, false)?;
        // Progress, audit and CAS bookkeeping cannot change an authority input.
        if !matches!(
            table,
            Table::CompactionJournal | Table::AuditOutbox | Table::AuditCursor
        ) {
            self.checkpoint_authority_changed.set(true);
        }
        if super::anchor_locks::affects_content_expiry(table, key) {
            self.content_expiry_changed.set(true);
        }
        if table == Table::UnitRefs {
            self.note_reference_source_change()?;
        }
        if !matches!(table, Table::AuditOutbox | Table::AuditCursor) {
            self.audit_dirty.set(true);
        }
        if new_carrier {
            let count = merged_pool_count(&opened)?
                .unwrap_or(0)
                .checked_add(1)
                .ok_or_else(|| Error::Corrupted("Merged original count overflow".into()))?;
            opened
                .insert(MERGED_POOL_COUNT, count.to_be_bytes().as_slice())
                .map_err(db_error)?;
        }
        if !write_pool_edit(
            &mut opened,
            self.crypto,
            table,
            key,
            Some(value),
            i64::from(!exists),
        )? {
            opened.insert(stored.as_ref(), value).map_err(db_error)?;
        }
        #[cfg(feature = "work-metrics")]
        self.touched_tables.borrow_mut().insert(table.name());
        Ok(())
    }

    pub(in crate::core) fn clear(&self, table: Table) -> Result<()> {
        // Release the redb iterator before mutating its table. A new scan
        // starts at the first remaining key, including for grouped rows.
        loop {
            let mut keys = Vec::new();
            self.visit_raw_while(table, &[], None, |key, _| {
                keys.push(key.to_vec());
                Ok(keys.len() < 128)
            })?;
            if keys.is_empty() {
                return Ok(());
            }
            for key in keys {
                if table == Table::VersionIndex {
                    self.delete_raw(table, &key)?;
                } else {
                    self.remove_raw(table, &key)?;
                }
            }
        }
    }

    pub(in crate::core) fn remove_raw(&self, table: Table, key: &[u8]) -> Result<()> {
        if table == Table::VersionIndex {
            return super::version_location_group::remove(self, key);
        }
        let old = super::local_value_pages::owned_pages(self, table, key)?;
        self.delete_raw(table, key)?;
        for page in old {
            self.delete_raw(Table::LocalValuePages, &page)?;
        }
        Ok(())
    }

    pub(in crate::core) fn delete_raw(&self, table: Table, key: &[u8]) -> Result<()> {
        let mut opened = self
            .native()
            .open_table(table.definition())
            .map_err(db_error)?;
        let stored = table.storage_key(key);
        let exists = if table.pool_prefix().is_some() {
            with_pooled_member(&opened, self.crypto, table, key, |_| ())?.is_some()
        } else {
            opened.get(stored.as_ref()).map_err(db_error)?.is_some()
        };
        if !exists {
            return Ok(());
        }
        self.advance_retirement_revision(table, key, true)?;
        // Progress, audit and CAS bookkeeping cannot change an authority input.
        if !matches!(
            table,
            Table::CompactionJournal | Table::AuditOutbox | Table::AuditCursor
        ) {
            self.checkpoint_authority_changed.set(true);
        }
        if super::anchor_locks::affects_content_expiry(table, key) {
            self.content_expiry_changed.set(true);
        }
        if table == Table::UnitRefs {
            self.note_reference_source_change()?;
        }
        if !matches!(table, Table::AuditOutbox | Table::AuditCursor) {
            self.audit_dirty.set(true);
        }
        if table == Table::CheckpointMergedOriginals {
            let count = merged_pool_count(&opened)?
                .and_then(|count| count.checked_sub(1))
                .ok_or_else(|| Error::Corrupted("Merged original count underflow".into()))?;
            opened
                .insert(MERGED_POOL_COUNT, count.to_be_bytes().as_slice())
                .map_err(db_error)?;
        }
        if !write_pool_edit(&mut opened, self.crypto, table, key, None, -1)? {
            opened.remove(stored.as_ref()).map_err(db_error)?;
        }
        #[cfg(feature = "work-metrics")]
        self.touched_tables.borrow_mut().insert(table.name());
        Ok(())
    }

    pub(in crate::core) fn put_plain<T: WireValue>(
        &self,
        table: Table,
        key: &[u8],
        value: &T,
    ) -> Result<()> {
        let mut bytes = encode(value)?;
        if table == Table::SegmentMeta {
            let meta = SegmentMeta::decode_wire(&bytes)?;
            super::source_index::put_hash(self, key, &meta.hash)?;
        } else if matches!(
            table,
            Table::Segments | Table::BootstrapSources | Table::AuthoritySegments
        ) {
            let wire = Vec::<u8>::decode_wire(&bytes)?;
            let header = crate::core::index::segment::verify_signature(&wire)?;
            if key != segment_key(&header.device, header.seq) {
                return Err(Error::Corrupted("Segment source key mismatch".into()));
            }
            super::source_index::put_hash(
                self,
                key,
                &crate::core::index::segment::segment_hash(&wire),
            )?;
            *bytes = wire;
        }
        self.put_raw(table, key, &bytes)
    }

    pub(in crate::core) fn put_sealed<T: WireValue>(
        &self,
        table: Table,
        key: &[u8],
        value: &T,
    ) -> Result<()> {
        let bytes = encode(value)?;
        if table == Table::VersionIndex {
            return super::version_location_group::put(self, key, &bytes);
        }
        if let Some(expected) = key_only_value(table, key) {
            if bytes.as_slice() != expected? {
                return Err(Error::Corrupted(
                    "Key-only row disagrees with its key".into(),
                ));
            }
            return self.put_raw(table, key, &[]);
        }
        super::local_value_pages::write(self, table, key, &bytes)
    }

    pub(in crate::core) fn put_file_state(&self, file: &FileId, state: &FileState) -> Result<()> {
        self.put_file_state_with_pool(file, state, false)
    }

    pub(in crate::core) fn put_file_state_with_pool(
        &self,
        file: &FileId,
        state: &FileState,
        reuse_pool: bool,
    ) -> Result<()> {
        super::entry_store::put_state(self, file, state, reuse_pool)?;
        super::policy_candidates::touch(self, *file)
    }

    pub(in crate::core) fn put_version(&self, version: &StoredVersion) -> Result<()> {
        self.put_version_inner(version, true, false)
    }

    pub(in crate::core) fn put_version_validated(&self, version: &StoredVersion) -> Result<()> {
        self.put_version_inner(version, true, true)
    }

    pub(in crate::core) fn put_compacted_version(&self, version: &StoredVersion) -> Result<()> {
        self.put_version_inner(version, false, false)
    }

    /// Single-pass insert for a brand-new single-head active version that
    /// becomes the file's current entry (no prior `FileState`).
    pub(in crate::core) fn put_new_current_version(
        &self,
        version: &StoredVersion,
        state: &FileState,
        original_validated: bool,
    ) -> Result<()> {
        if !original_validated {
            version.validate_original()?;
        }
        self.audit_fact(
            Some(version.record.file),
            Some(version.record.id),
            version.record.content().map(|body| body.size),
            Some(false),
            version.record.content().is_some(),
        )?;
        super::entry_store::put_new_current(self, version, state, true)?;
        super::policy_candidates::register_and_touch_new_current(self, version, state)
    }

    fn put_version_inner(
        &self,
        version: &StoredVersion,
        register_policy_candidate: bool,
        original_validated: bool,
    ) -> Result<()> {
        if !original_validated {
            version.validate_original()?;
        }
        self.audit_fact(
            Some(version.record.file),
            Some(version.record.id),
            version.record.content().map(|body| body.size),
            Some(false),
            version.record.content().is_some(),
        )?;
        let previous = super::entry_store::version(self, &version.record.id, false)?;
        let comparison = super::version_order::prepare_put(self, previous.as_ref(), version)?;
        super::entry_store::retain_input_validated(self, version, true)?;
        super::version_order::finish_put(self, version, comparison)?;
        if register_policy_candidate {
            super::policy_candidates::register(self, version, previous.as_ref())?;
        }
        Ok(())
    }

    pub(in crate::core) fn retain_version_input(&self, version: &StoredVersion) -> Result<()> {
        version.validate_original()?;
        super::entry_store::retain_input_validated(self, version, false)
    }

    pub(in crate::core) fn retain_version_input_validated(
        &self,
        version: &StoredVersion,
    ) -> Result<()> {
        super::entry_store::retain_input_validated(self, version, false)
    }

    pub(in crate::core) fn put_index_event(
        &self,
        event: &crate::core::index::apply::IndexEvent,
    ) -> Result<()> {
        event.validate_original()?;
        let authority = crate::core::index::membership::is_membership_input(&event.record);
        let table = if authority {
            Table::AuthorityInputs
        } else {
            Table::IndexEvents
        };
        let other = if authority {
            Table::IndexEvents
        } else {
            Table::AuthorityInputs
        };
        let key = event.key();
        if self.get_raw(other, &key)?.is_some() {
            return Err(Error::Corrupted(
                "Source input is in the wrong partition".into(),
            ));
        }
        if let Some(previous) =
            self.get_sealed::<crate::core::index::apply::IndexEvent>(table, &key)?
        {
            if previous.record_body != event.record_body || previous.time_ms != event.time_ms {
                return Err(Error::Corrupted("Original source input changed".into()));
            }
            super::source_index::require_record(
                self,
                &event.device,
                event.seq,
                event.ordinal,
                &event.record,
            )?;
            super::policy_order::expect_original(self, event)?;
            return Ok(());
        }
        let next_count = if authority {
            Some(
                self.get_sealed::<u64>(Table::Settings, super::source_index::AUTHORITY_COUNT_KEY)?
                    .unwrap_or(0)
                    .checked_add(1)
                    .ok_or_else(|| Error::Corrupted("Authority input count overflow".into()))?,
            )
        } else {
            None
        };
        super::policy_order::source_will_insert(self, event)?;
        super::source_index::put_record(
            self,
            &event.device,
            event.seq,
            event.ordinal,
            &event.record,
        )?;
        if authority {
            self.put_sealed(table, &key, event)?;
        } else {
            super::event_originals::write(self, event)?;
            // Archived and excluded originals are discoverable too. Indexing
            // a candidate never admits it or applies its author's controls.
            if let crate::core::index::IndexRecord::AnchorCandidate(candidate) = &event.record
                && candidate.vault_id == self.identity()?.vault_id
            {
                super::anchor_events::index(self, event)?;
            }
        }
        if let Some(count) = next_count {
            self.put_sealed(
                Table::Settings,
                super::source_index::AUTHORITY_COUNT_KEY,
                &count,
            )?;
        }
        Ok(())
    }

    /// Install a completely verified first catalogue in its publication writer.
    pub(in crate::core) fn install_pack_catalogue(
        &self,
        intern_id: u64,
        locator: &crate::core::index::PackLocator,
    ) -> Result<()> {
        let mut groups = super::pack_slots::PackGroups::load(self, intern_id)?;
        if locator.pack.pack_id() != Some(groups.identity()) || !locator.is_well_formed() {
            return Err(Error::Corrupted(
                "Catalogue identity or range differs".into(),
            ));
        }
        for (unit, offset, length, encryption) in locator.located_units() {
            self.install_pack_catalogue_unit(&mut groups, &unit, offset, length, encryption)?;
        }
        Ok(())
    }

    /// One range from a complete prevalidated first catalogue; no slot is activated.
    pub(in crate::core) fn install_pack_catalogue_unit(
        &self,
        groups: &mut super::pack_slots::PackGroups,
        unit: &[u8; 32],
        offset: u64,
        length: u64,
        encryption: crate::core::index::UnitEncryption,
    ) -> Result<bool> {
        let identity = groups.identity();
        if length == 0
            || offset
                .checked_add(length)
                .is_none_or(|n| n > identity.length_bytes())
        {
            return Err(Error::Corrupted(
                "Catalogue range differs from exact identity".into(),
            ));
        }
        let value = PackLocatorValue {
            pack_length_bytes: identity.length_bytes(),
            offset_bytes: offset,
            length_bytes: length,
            group: groups.position(self, encryption)?,
        };
        super::unit_index::insert_range(self, unit, groups.intern_id(), &value)
    }

    /// Later locators can only repeat an already authenticated frozen range.
    pub(in crate::core) fn put_pack_locator(
        &self,
        locator: &crate::core::index::PackLocator,
    ) -> Result<()> {
        let identity = locator
            .pack
            .pack_id()
            .ok_or_else(|| Error::Corrupted("Invalid pack identity".into()))?;
        let (prepared, _, _, active) = super::pack_slots::publication(self, identity)?
            .ok_or_else(|| Error::Corrupted("Pack has no owner publication".into()))?;
        if !active || !locator.is_well_formed() {
            return Err(Error::Corrupted("Pack publication is not active".into()));
        }
        let encryptions = super::pack_slots::encryptions(self, prepared.intern_id)?;
        for (unit, offset, length, encryption) in locator.located_units() {
            let value =
                super::unit_index::range(self, &unit, prepared.intern_id)?.ok_or_else(|| {
                    Error::Corrupted("Locator adds a unit outside the frozen catalogue".into())
                })?;
            if value.offset_bytes != offset
                || value.length_bytes != length
                || value.pack_length_bytes != identity.length_bytes()
                || encryptions.get(value.group as usize) != Some(&encryption)
            {
                return Err(Error::Corrupted(
                    "Locator differs from its frozen catalogue".into(),
                ));
            }
        }
        Ok(())
    }

    /// Keep a device's newest published position (by its own log order).
    pub(in crate::core) fn put_sync_position(
        &self,
        device: &DeviceId,
        seq: u64,
        position: &crate::core::index::SyncPosition,
    ) -> Result<()> {
        if self
            .sync_position(device)?
            .is_some_and(|(known, _)| known > seq)
        {
            return Ok(());
        }
        // Both admission and history reconstruction visit records in order.
        // Later positions in one segment supersede earlier positions there.
        self.put_sealed(
            Table::SyncPositions,
            &device.0,
            &StoredSyncPosition {
                seq,
                position: position.clone(),
            },
        )
    }

    pub(in crate::core) fn put_frontier(
        &self,
        device: &DeviceId,
        entry: &FrontierEntry,
    ) -> Result<()> {
        self.put_plain(Table::SeenFrontier, &device.0, entry)
    }

    pub(in crate::core) fn put_member(
        &self,
        member: &MemberRecord,
        admission_body: &HashedBytes,
    ) -> Result<()> {
        crate::core::index::validate_member_admission(admission_body, member)?;
        self.put_sealed(
            Table::Members,
            &member.device.0,
            &MemberState {
                admission_body: admission_body.clone(),
                member: member.clone(),
            },
        )
    }

    pub(in crate::core) fn put_epoch_key(&self, epoch: KeyEpoch, key: &[u8; 32]) -> Result<()> {
        let table_key = epoch.0;
        self.put_sealed(
            Table::EpochKeys,
            &table_key,
            &crate::core::wire::database::EpochKeyRow {
                epoch,
                key_secret: Zeroizing::new(*key),
            },
        )
    }

    pub(in crate::core) fn put_identity(&self, identity: &Identity) -> Result<()> {
        self.put_sealed(Table::Identity, b"device", identity)
    }

    /// Finish a source-generation change before capturing exact native root counts.
    pub(in crate::core) fn flush_reference_source_generation(&self) -> Result<()> {
        let changes = self.reference_source_changes.get();
        if changes != 0 {
            let generation = self
                .get_sealed::<super::reference_repair::Generation>(
                    Table::Settings,
                    super::reference_repair::SOURCE_GENERATION_KEY,
                )?
                .map(|generation| generation.0)
                .unwrap_or(0)
                .checked_add(changes)
                .ok_or_else(|| Error::Corrupted("Reference source generation overflow".into()))?;
            self.put_sealed(
                Table::Settings,
                super::reference_repair::SOURCE_GENERATION_KEY,
                &super::reference_repair::Generation(generation),
            )?;
            self.reference_source_changes.set(0);
        }
        Ok(())
    }

    /// The caller has independently verified the replacement authority and
    /// reset the preceding policy projection within this same transaction.
    pub(in crate::core) fn bind_checkpoint_policy_authority(
        &mut self,
        authority: &crate::core::vault::devices::VerifiedPolicyAuthority,
    ) {
        self.policy_authority = Some(self.crypto().lookup(
            super::policy_order::AUTHORITY_MAC_DOMAIN,
            authority.commitment(),
        ));
        self.publish_policy_authority = true;
    }

    pub(in crate::core) fn commit(mut self) -> Result<()> {
        self.flush_reference_source_generation()?;
        super::policy_order::finish_writer(&self)?;
        // The local expiry revision invalidates a cache and adds no audited effect.
        let audit_dirty = self.audit_dirty.get();
        if matches!(self.roots, RootNames::Active)
            && !self.ephemeral
            && self.content_expiry_changed.get()
        {
            let mut revision = [0; 16];
            crate::core::crypto::fill_random(&mut revision)?;
            // The cache belongs to the active native roots. The journal is
            // outside the snapshot copied into a staged checkpoint.
            self.put_sealed(
                Table::CompactionJournal,
                super::anchor_locks::CONTENT_EXPIRY_REVISION,
                &revision.to_vec(),
            )?;
        }
        let facts = self.audit_facts.borrow().clone();
        let state = crate::core::audit::scope::before_commit(
            &self,
            self.audit_database_identity,
            audit_dirty,
            &facts,
        )?;
        #[cfg(test)]
        if let Some(state) = state.as_ref() {
            crate::core::audit::scope::fault_write(&state.state, "before_business_commit");
        }
        // Readers take this lock before beginning their redb snapshot. Hold it
        // across commit and context publication so neither mixed pairing exists.
        let mut authority = if self.publish_policy_authority {
            Some(
                self.policy_authority_state
                    .ok_or_else(|| {
                        Error::Corrupted("Policy authority writer has no coordinator".into())
                    })?
                    .write()
                    .map_err(|_| Error::Locked("Policy authority lock poisoned".into()))?,
            )
        } else {
            None
        };
        #[cfg(feature = "work-metrics")]
        let tables = self.touched_tables.into_inner();

        let (use_group_commit, my_epoch) = if let Some(coordinator) = &self.group_commit {
            let mut gc_state = coordinator
                .state
                .lock()
                .map_err(|_| Error::Locked("Group commit state lock poisoned".into()))?;
            if gc_state.waiters > 0
                || gc_state.barrier_in_flight
                || gc_state.current_epoch > gc_state.persisted_epoch
            {
                gc_state.current_epoch += 1;
                (true, gc_state.current_epoch)
            } else {
                (false, 0)
            }
        } else {
            (false, 0)
        };

        if use_group_commit {
            self.txn.set_durability(KvDurability::None);
        }

        let revision = self.group_commit.as_ref().filter(|_| {
            matches!(self.roots, RootNames::Active)
                && (self.checkpoint_authority_changed.get() || self.publish_policy_authority)
        });
        // Odd values identify the interval between starting the commit and
        // publishing the new metadata. Aborted commits may discard a cache entry.
        if let Some(coordinator) = revision {
            coordinator
                .checkpoint_authority_revision
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
        let committed = timed(RedbCommitDuration, || self.txn.commit());
        if committed.is_ok()
            && let Some(coordinator) = &self.group_commit
        {
            coordinator
                .write_generation
                .fetch_add(1, std::sync::atomic::Ordering::Release);
        }
        if let Some(coordinator) = revision {
            coordinator
                .checkpoint_authority_revision
                .fetch_add(1, std::sync::atomic::Ordering::Release);
        }
        match committed
            .inspect(|_| {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::MetadataCommit,
                    1,
                )
            })
            .map_err(db_error)
        {
            Ok(()) => {
                #[cfg(feature = "work-metrics")]
                Self::record_tables(&tables);
                if let Some(state) = authority.as_mut() {
                    **state = self.policy_authority;
                }
                // Audit callbacks can open snapshots of the committed database.
                drop(authority);
                drop(self._mutation.take());

                if use_group_commit {
                    if let Some(coordinator) = &self.group_commit {
                        let mut gc_state = coordinator.state.lock().map_err(|_| {
                            Error::Locked("Group commit state lock poisoned".into())
                        })?;
                        while gc_state.persisted_epoch < my_epoch {
                            if !gc_state.barrier_in_flight {
                                gc_state.barrier_in_flight = true;
                                let target_epoch = gc_state.current_epoch;
                                drop(gc_state);

                                let barrier_result = (|| -> Result<()> {
                                    let _barrier_mutation = self
                                        .mutation_mutex
                                        .as_ref()
                                        .map(|m| {
                                            m.lock().map_err(|_| {
                                                Error::Locked("Mutation lock poisoned".into())
                                            })
                                        })
                                        .transpose()?;
                                    let db = self.db_handle.as_ref().ok_or(Error::Aborted)?;
                                    let mut barrier_tx = db.begin_write().map_err(db_error)?;
                                    barrier_tx.set_durability(KvDurability::Immediate);
                                    timed(RedbCommitDuration, || barrier_tx.commit())
                                        .map_err(db_error)?;
                                    record(RedbDurabilityBarrierCommit, 1);
                                    Ok(())
                                })();

                                let mut gc_state = coordinator.state.lock().map_err(|_| {
                                    Error::Locked("Group commit state lock poisoned".into())
                                })?;
                                gc_state.barrier_in_flight = false;
                                if barrier_result.is_ok() {
                                    gc_state.persisted_epoch =
                                        target_epoch.max(gc_state.persisted_epoch);
                                }
                                coordinator.condvar.notify_all();
                                barrier_result?;
                                break;
                            } else {
                                gc_state = coordinator.condvar.wait(gc_state).map_err(|_| {
                                    Error::Locked("Group commit condvar wait poisoned".into())
                                })?;
                            }
                        }
                    }
                } else if let Some(coordinator) = &self.group_commit {
                    let mut gc_state = coordinator
                        .state
                        .lock()
                        .map_err(|_| Error::Locked("Group commit state lock poisoned".into()))?;
                    gc_state.persisted_epoch = gc_state.current_epoch;
                    coordinator.condvar.notify_all();
                }

                #[cfg(test)]
                if let Some(state) = state.as_ref() {
                    crate::core::audit::scope::fault_write(&state.state, "after_business_commit");
                }
                if let Some(state) = state {
                    crate::core::audit::scope::after_commit(&state);
                }
                Ok(())
            }
            Err(error) => {
                drop(authority);
                if let Some(state) = state {
                    crate::core::audit::scope::uncertain_commit(&state.state);
                }
                Err(error)
            }
        }
    }
}

/// The local index database.
#[derive(Clone)]
pub struct MetadataStore {
    pub(in crate::core) db: Arc<KvDatabase>,
    pub(super) mutation: Arc<std::sync::Mutex<()>>,
    pub(super) group_commit: Arc<GroupCommitCoordinator>,
    crypto: Option<Arc<LocalCrypto>>,
    checkpoint_owner: Option<super::checkpoint_fence::Fence>,
    roots: RootNames,
    policy_authority: Arc<std::sync::RwLock<Option<[u8; 32]>>>,
    version_locations_ungrouped: Arc<std::sync::atomic::AtomicBool>,
}

/// A source reader holds neither a database snapshot nor a key alive across calls.
/// Closing the owning metadata generation invalidates every subsequent read.
pub(in crate::core) struct WeakReader {
    db: std::sync::Weak<KvDatabase>,
    crypto: std::sync::Weak<LocalCrypto>,
    roots: RootNames,
    policy_authority: std::sync::Weak<std::sync::RwLock<Option<[u8; 32]>>>,
    version_locations_ungrouped: std::sync::Weak<std::sync::atomic::AtomicBool>,
}
impl WeakReader {
    /// One authenticated MVCC read without retaining the vault mutex. The key
    /// and database are upgraded only for this call, with the same policy
    /// authority capture as MetadataStore::read.
    pub(in crate::core) fn with_read_tx<T>(
        &self,
        read: impl FnOnce(&ReadTx<'_>) -> Result<T>,
    ) -> Result<T> {
        let crypto = self
            .crypto
            .upgrade()
            .ok_or_else(|| Error::Locked("Metadata reader is closed".into()))?;
        let db = self
            .db
            .upgrade()
            .ok_or_else(|| Error::Locked("Metadata database is closed".into()))?;
        let policy = self
            .policy_authority
            .upgrade()
            .ok_or_else(|| Error::Locked("Metadata policy generation is closed".into()))?;
        let ungrouped = self
            .version_locations_ungrouped
            .upgrade()
            .map(|flag| flag.load(std::sync::atomic::Ordering::Acquire))
            .unwrap_or(false);
        let authority = policy
            .read()
            .map_err(|_| Error::Locked("Policy authority lock poisoned".into()))?;
        let tx = ReadTx {
            txn: db.begin_read().map_err(db_error)?,
            roots: self.roots,
            crypto: &crypto,
            policy_authority: *authority,
            version_locations_ungrouped: ungrouped,
        };
        crate::core::work_metrics::record(
            crate::core::work_metrics::Counter::MetadataReadTransaction,
            1,
        );
        drop(authority);
        read(&tx)
    }

    /// The local keys alone, without a database transaction. Names of
    /// device-local files are derived from them.
    pub(in crate::core) fn with_crypto<T>(
        &self,
        use_keys: impl FnOnce(&LocalCrypto) -> Result<T>,
    ) -> Result<T> {
        let crypto = self
            .crypto
            .upgrade()
            .ok_or_else(|| Error::Locked("Metadata reader is closed".into()))?;
        use_keys(&crypto)
    }
}

/// Password/config writers also participate before the storage key is unlocked.
pub(super) struct UnsealedWriteTx<'a> {
    transaction: KvWriteTx,
    _mutation: std::sync::MutexGuard<'a, ()>,
}
impl std::ops::Deref for UnsealedWriteTx<'_> {
    type Target = KvWriteTx;
    fn deref(&self) -> &Self::Target {
        &self.transaction
    }
}
impl UnsealedWriteTx<'_> {
    pub(super) fn commit(self) -> Result<()> {
        self.transaction.commit()
    }
}

impl MetadataStore {
    pub(in crate::core) fn weak_reader(&self) -> Result<WeakReader> {
        Ok(WeakReader {
            db: Arc::downgrade(&self.db),
            roots: self.roots,
            policy_authority: Arc::downgrade(&self.policy_authority),
            version_locations_ungrouped: Arc::downgrade(&self.version_locations_ungrouped),
            crypto: Arc::downgrade(
                self.crypto
                    .as_ref()
                    .ok_or_else(|| Error::Locked("Metadata store is locked".into()))?,
            ),
        })
    }
    /// Create a database with every table using the default `redb` backend.
    pub fn create(path: impl AsRef<std::path::Path>) -> Result<Self> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path.as_ref())
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    Error::AlreadyExists("Metadata database already exists".into())
                } else {
                    error.into()
                }
            })?;
        let db = KvDatabase::create_redb_file(file)?;
        Self::create_on_database(db)
    }

    /// Create a fresh in-memory metadata store backed by [`MetadataBackendKind::Memory`].
    pub fn create_in_memory() -> Result<Self> {
        Self::create_on_database(KvDatabase::create_in_memory())
    }

    /// Create a new metadata store backed by the Pure-Rust `fjall` LSM-Tree engine.
    #[cfg(feature = "fjall-backend")]
    pub fn create_fjall(path: impl AsRef<std::path::Path>) -> Result<Self> {
        Self::create_on_database(KvDatabase::create_fjall(path)?)
    }

    /// Open an existing metadata store backed by `fjall`.
    #[cfg(feature = "fjall-backend")]
    pub fn open_fjall(path: impl AsRef<std::path::Path>) -> Result<Self> {
        Self::open_on_database(KvDatabase::open_fjall(path)?)
    }

    /// Create a new metadata store backed by LMDB (`heed`).
    #[cfg(feature = "lmdb-backend")]
    pub fn create_lmdb(path: impl AsRef<std::path::Path>) -> Result<Self> {
        Self::create_on_database(KvDatabase::create_lmdb(path)?)
    }

    /// Open an existing metadata store backed by LMDB (`heed`).
    #[cfg(feature = "lmdb-backend")]
    pub fn open_lmdb(path: impl AsRef<std::path::Path>) -> Result<Self> {
        Self::open_on_database(KvDatabase::open_lmdb(path)?)
    }

    /// Returns true if a vault directory contains `metadata.redb`, `metadata.fjall`, or `metadata.lmdb`.
    pub fn vault_metadata_exists(dir: &std::path::Path) -> bool {
        dir.join("metadata.redb").is_file()
            || dir.join("metadata.fjall").is_dir()
            || dir.join("metadata.lmdb").is_dir()
    }

    /// Create a vault's metadata store inside `dir`.
    ///
    /// Uses `redb` (`metadata.redb`) by default; set `CIPHERFS_METADATA_BACKEND=fjall`
    /// or `lmdb` to initialize on `metadata.fjall/` or `metadata.lmdb/`.
    pub fn create_in_vault_dir(dir: &std::path::Path) -> Result<Self> {
        if Self::vault_metadata_exists(dir) {
            return Err(Error::AlreadyExists(
                "Metadata database already exists".into(),
            ));
        }
        #[cfg(feature = "fjall-backend")]
        if std::env::var("CIPHERFS_METADATA_BACKEND")
            .ok()
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case("fjall"))
        {
            return Self::create_fjall(dir.join("metadata.fjall"));
        }
        #[cfg(feature = "lmdb-backend")]
        if std::env::var("CIPHERFS_METADATA_BACKEND")
            .ok()
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case("lmdb"))
        {
            return Self::create_lmdb(dir.join("metadata.lmdb"));
        }
        Self::create(dir.join("metadata.redb"))
    }

    /// Open a vault's metadata store inside `dir`, auto-detecting `metadata.redb`,
    /// `metadata.fjall/`, or `metadata.lmdb/`.
    pub fn open_in_vault_dir(dir: &std::path::Path) -> Result<Self> {
        let redb_path = dir.join("metadata.redb");
        let fjall_path = dir.join("metadata.fjall");
        let lmdb_path = dir.join("metadata.lmdb");
        let has_redb = redb_path.is_file();
        let has_fjall = fjall_path.is_dir();
        let has_lmdb = lmdb_path.is_dir();
        let active_count = usize::from(has_redb) + usize::from(has_fjall) + usize::from(has_lmdb);
        if active_count > 1 {
            return Err(Error::InvalidConfig(
                "Multiple metadata databases exist in vault directory; rename inactive backups before opening"
                    .into(),
            ));
        }
        if has_fjall {
            #[cfg(feature = "fjall-backend")]
            return Self::open_fjall(fjall_path);
            #[cfg(not(feature = "fjall-backend"))]
            return Err(Error::Unsupported(
                "Vault uses metadata.fjall but this binary was built without fjall-backend".into(),
            ));
        }
        if has_lmdb {
            #[cfg(feature = "lmdb-backend")]
            return Self::open_lmdb(lmdb_path);
            #[cfg(not(feature = "lmdb-backend"))]
            return Err(Error::Unsupported(
                "Vault uses metadata.lmdb but this binary was built without lmdb-backend".into(),
            ));
        }
        Self::open(redb_path)
    }

    /// Initialize a new metadata store on any pluggable [`KvBackend`].
    pub fn create_with_backend(backend: impl KvBackend) -> Result<Self> {
        Self::create_on_database(KvDatabase::from_backend(backend))
    }

    /// Initialize a new metadata store on an already constructed [`KvDatabase`].
    pub fn create_on_database(db: KvDatabase) -> Result<Self> {
        let txn = db
            .begin_write()
            .inspect(|_| {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::MetadataWriteTransaction,
                    1,
                )
            })
            .map_err(db_error)?;
        for table in Table::ALL {
            txn.open_table(table.definition()).map_err(db_error)?;
        }
        super::cas::initialize_tables(&txn)?;
        mark_anchor_tables(&txn)?;
        mark_reclaimer_table(&txn)?;
        let ungrouped = !db.prefers_row_grouping();
        if ungrouped {
            txn.open_table(Table::Settings.definition())
                .map_err(db_error)?
                .insert(VERSION_LOCATIONS_UNGROUPED_MARKER, b"1".as_slice())
                .map_err(db_error)?;
        }
        super::schema::initialize(
            &txn,
            Table::Settings.definition(),
            super::schema::CURRENT_SCHEMA,
        )?;
        timed(RedbCommitDuration, || txn.commit())
            .inspect(|_| {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::MetadataCommit,
                    1,
                )
            })
            .map_err(db_error)?;
        Ok(Self {
            db: Arc::new(db),
            mutation: Arc::default(),
            group_commit: Arc::default(),
            crypto: None,
            roots: RootNames::Active,
            checkpoint_owner: None,
            policy_authority: Arc::default(),
            version_locations_ungrouped: Arc::new(std::sync::atomic::AtomicBool::new(ungrouped)),
        })
    }

    /// Open an existing database using the default `redb` backend.
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self> {
        let db = KvDatabase::open_redb(path.as_ref())?;
        Self::open_on_database(db)
    }

    /// Open an existing metadata store on any pluggable [`KvBackend`].
    pub fn open_with_backend(backend: impl KvBackend) -> Result<Self> {
        Self::open_on_database(KvDatabase::from_backend(backend))
    }

    /// Open an existing metadata store on an already constructed [`KvDatabase`].
    pub fn open_on_database(db: KvDatabase) -> Result<Self> {
        super::schema::require(
            &db,
            Table::Settings.definition(),
            super::schema::CURRENT_SCHEMA,
        )?;
        ensure_anchor_tables(&db)?;
        ensure_reclaimer_table(&db)?;
        {
            let txn = db
                .begin_read()
                .inspect(|_| {
                    crate::core::work_metrics::record(
                        crate::core::work_metrics::Counter::MetadataReadTransaction,
                        1,
                    )
                })
                .map_err(db_error)?;
            for table in Table::ALL {
                txn.open_table(table.definition()).map_err(|_| {
                    Error::Corrupted(format!(
                        "Required metadata table {} is missing",
                        table.name()
                    ))
                })?;
            }
            super::cas::require_tables(&txn)?;
        }
        let ungrouped = read_version_locations_ungrouped(&db)?;
        Ok(Self {
            db: Arc::new(db),
            mutation: Arc::default(),
            group_commit: Arc::default(),
            crypto: None,
            roots: RootNames::Active,
            checkpoint_owner: None,
            policy_authority: Arc::default(),
            version_locations_ungrouped: Arc::new(std::sync::atomic::AtomicBool::new(ungrouped)),
        })
    }

    /// Whether `Table::VersionIndex` is currently stored ungrouped (1 exact key per VersionId).
    pub(in crate::core) fn version_locations_ungrouped(&self) -> bool {
        self.version_locations_ungrouped
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Crash-safely unpack any 4-in-1 grouped `Table::VersionIndex` rows (e.g. after
    /// converting an existing `redb` database to an LSM-Tree backend like `fjall`)
    /// into standalone exact-key rows, then mark the table ungrouped so future lookups
    /// use O(1) exact point `get(id)` hitting Bloom filters.
    pub(in crate::core) fn unpack_version_locations(&self) -> Result<u64> {
        use super::version_location_group as group;
        const BATCH_GROUPS: usize = 20_000;
        let crypto = self.crypto()?;
        let _mutation = self
            .mutation
            .lock()
            .map_err(|_| Error::Locked("Local database mutation lock poisoned".into()))?;
        let mut total_unpacked = 0u64;
        let mut cursor: Option<Vec<u8>> = None;

        loop {
            let mut batch: Vec<([u8; 32], Vec<u8>)> = Vec::new();
            {
                let read = self.db.begin_read().map_err(db_error)?;
                let table = read
                    .open_table(Table::VersionIndex.definition())
                    .map_err(db_error)?;
                let lower = match &cursor {
                    Some(prev) => std::ops::Bound::Excluded(prev.as_slice()),
                    None => std::ops::Bound::Unbounded,
                };
                for row in table
                    .range((lower, std::ops::Bound::<&[u8]>::Unbounded))
                    .map_err(db_error)?
                {
                    let (k, v) = row.map_err(db_error)?;
                    let key_bytes = k.value();
                    let val_bytes = v.value();
                    if key_bytes.len() == 32 && group::is_group(val_bytes) {
                        let first: [u8; 32] = crate::core::helpers::try_bytes_into(key_bytes)?;
                        batch.push((first, val_bytes.to_vec()));
                        if batch.len() >= BATCH_GROUPS {
                            cursor = Some(first.to_vec());
                            break;
                        }
                    }
                }
            }
            if batch.is_empty() {
                break;
            }
            let mut write = self.db.begin_write().map_err(db_error)?;
            write.set_durability(KvDurability::None);
            {
                let mut table = write
                    .open_table(Table::VersionIndex.definition())
                    .map_err(db_error)?;
                for (first, sealed) in &batch {
                    let members = group::open(crypto, *first, sealed)?;
                    let mut replaces_first = false;
                    for member in members {
                        let wire = member.row().encode_wire()?;
                        let standalone =
                            crypto.seal(Table::VersionIndex.name(), &member.id, &wire)?;
                        if member.id == *first {
                            replaces_first = true;
                        }
                        table.insert(&member.id, &standalone).map_err(db_error)?;
                    }
                    if !replaces_first {
                        table.remove(first.as_slice()).map_err(db_error)?;
                    }
                    total_unpacked += 1;
                }
            }
            write.commit().map_err(db_error)?;
            if batch.len() < BATCH_GROUPS {
                break;
            }
        }

        let mut finish = self.db.begin_write().map_err(db_error)?;
        finish.set_durability(KvDurability::Immediate);
        finish
            .open_table(Table::Settings.definition())
            .map_err(db_error)?
            .insert(VERSION_LOCATIONS_UNGROUPED_MARKER, b"1".as_slice())
            .map_err(db_error)?;
        finish.commit().map_err(db_error)?;
        self.version_locations_ungrouped
            .store(true, std::sync::atomic::Ordering::Release);
        tracing::info!(
            event_code = "version_locations_unpacked",
            unpacked_groups = total_unpacked,
            backend = self.db.kind().as_str(),
            "Unpacked VersionIndex groups for exact-key point lookups"
        );
        Ok(total_unpacked)
    }

    /// Identify which storage backend powers this metadata store.
    pub(in crate::core) fn write_generation(&self) -> u64 {
        self.group_commit
            .write_generation
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Returns the storage engine backing this metadata store.
    pub fn backend_kind(&self) -> MetadataBackendKind {
        self.db.kind()
    }

    /// A handle for lock-free reads of plain tables such as pack locators.
    pub(in crate::core) fn shared(&self) -> std::sync::Weak<KvDatabase> {
        Arc::downgrade(&self.db)
    }

    pub(in crate::core) fn locked_view(&self) -> Self {
        Self {
            db: self.db.clone(),
            mutation: self.mutation.clone(),
            group_commit: self.group_commit.clone(),
            crypto: None,
            roots: RootNames::Active,
            checkpoint_owner: None,
            policy_authority: self.policy_authority.clone(),
            version_locations_ungrouped: self.version_locations_ungrouped.clone(),
        }
    }

    /// Install the local storage key and authenticate the sealed identity.
    pub(in crate::core) fn unlock(
        &mut self,
        local_key: &[u8; 32],
        require_identity: bool,
    ) -> Result<()> {
        crate::core::crypto::memory::harden_process_memory()?;
        if self.crypto.is_some() {
            return Err(Error::Locked("Metadata store is already unlocked".into()));
        }
        self.crypto = Some(Arc::new(LocalCrypto::derive(local_key)?));
        if require_identity {
            if let Err(error) = self.read().and_then(|tx| tx.identity().map(drop)) {
                self.crypto = None;
                return Err(error);
            }
        }
        Ok(())
    }

    /// Forget the local key.
    pub fn lock(&mut self) {
        self.crypto = None;
    }

    fn crypto(&self) -> Result<&LocalCrypto> {
        self.crypto
            .as_deref()
            .ok_or_else(|| Error::Locked("Metadata store is locked".into()))
    }

    pub(in crate::core) fn object_identity_key(
        &self,
    ) -> Option<&crate::core::index::ObjectIdentityKey> {
        self.crypto.as_ref()?.object_identity_key()
    }

    pub(in crate::core) fn initialize_object_identity(&self, master: &[u8; 32]) -> Result<()> {
        self.crypto()?.initialize_object_identity(master)
    }

    pub(in crate::core) fn shared_crypto(&self) -> Result<std::sync::Weak<LocalCrypto>> {
        self.crypto
            .as_ref()
            .map(Arc::downgrade)
            .ok_or_else(|| Error::Locked("Metadata store is locked".into()))
    }

    pub(in crate::core) fn read(&self) -> Result<ReadTx<'_>> {
        let authority = self
            .policy_authority
            .read()
            .map_err(|_| Error::Locked("Policy authority lock poisoned".into()))?;
        Ok(ReadTx {
            txn: self
                .db
                .begin_read()
                .inspect(|_| {
                    crate::core::work_metrics::record(
                        crate::core::work_metrics::Counter::MetadataReadTransaction,
                        1,
                    )
                })
                .map_err(db_error)?,
            crypto: self.crypto()?,
            roots: self.roots,
            policy_authority: *authority,
            version_locations_ungrouped: self.version_locations_ungrouped(),
        })
    }

    pub(in crate::core) fn write(&self) -> Result<WriteTx<'_>> {
        self.write_for_fence(self.checkpoint_owner.as_ref())
    }

    pub(in crate::core) fn write_for_checkpoint(
        &self,
        owner: &super::checkpoint_fence::Fence,
    ) -> Result<WriteTx<'_>> {
        self.write_for_fence(Some(owner))
    }

    /// Publish the verified execution context with the complete native root switch.
    pub(in crate::core) fn write_for_checkpoint_with_policy_authority(
        &self,
        owner: &super::checkpoint_fence::Fence,
        authority: &crate::core::vault::devices::VerifiedPolicyAuthority,
    ) -> Result<WriteTx<'_>> {
        let expected = self.policy_authority_fingerprint(authority)?;
        let mut tx = self.write_for_checkpoint(owner)?;
        tx.policy_authority = Some(expected);
        tx.publish_policy_authority = true;
        Ok(tx)
    }

    fn write_for_fence(
        &self,
        owner: Option<&super::checkpoint_fence::Fence>,
    ) -> Result<WriteTx<'_>> {
        self.write_with_checkpoint_base(owner)
    }

    /// Process-local revision of the inputs to checkpoint authority verification.
    /// Inactive-root changes cannot affect active authority until publication.
    pub(in crate::core) fn checkpoint_authority_revision(&self) -> Result<u64> {
        let revision = self
            .group_commit
            .checkpoint_authority_revision
            .load(std::sync::atomic::Ordering::Acquire);
        if revision % 2 != 0 {
            return Err(Error::Locked(
                "Checkpoint authority inputs are being committed".into(),
            ));
        }
        Ok(revision)
    }

    /// Open a non-durable writer for disposable in-process verification databases.
    pub(in crate::core) fn write_ephemeral(&self) -> Result<WriteTx<'_>> {
        let mut tx = self.write()?;
        // Disposable replay has no open file handles and must reproduce
        // the baseline with deterministic native rows.
        tx.ephemeral = true;
        tx.txn.set_durability(KvDurability::None);
        Ok(tx)
    }

    /// Compact an exclusively owned private database in place, preserving its inode.
    pub(in crate::core) fn compact_private(&mut self) -> Result<()> {
        let db = Arc::get_mut(&mut self.db).ok_or_else(|| {
            Error::Locked("Checkpoint compaction requires an exclusive database".into())
        })?;
        let mut compacted_passes_count = 0;
        for _ in 0..8 {
            if !db.compact().map_err(db_error)? {
                break;
            }
            compacted_passes_count += 1;
        }
        tracing::debug!(
            event_code = "checkpoint_private_compaction",
            outcome = "ran",
            compacted_passes_count
        );
        Ok(())
    }

    fn write_with_checkpoint_base(
        &self,
        owner: Option<&super::checkpoint_fence::Fence>,
    ) -> Result<WriteTx<'_>> {
        {
            let mut gc_state = self
                .group_commit
                .state
                .lock()
                .map_err(|_| Error::Locked("Group commit state lock poisoned".into()))?;
            gc_state.waiters += 1;
        }
        let mutation = self
            .mutation
            .lock()
            .map_err(|_| Error::Locked("Local database mutation lock poisoned".into()))?;
        {
            let mut gc_state = self
                .group_commit
                .state
                .lock()
                .map_err(|_| Error::Locked("Group commit state lock poisoned".into()))?;
            gc_state.waiters -= 1;
        }
        let authority = self
            .policy_authority
            .read()
            .map_err(|_| Error::Locked("Policy authority lock poisoned".into()))?;
        let native = self
            .db
            .begin_write()
            .inspect(|_| {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::MetadataWriteTransaction,
                    1,
                )
            })
            .map_err(db_error)?;
        let mut tx = WriteTx {
            txn: native,
            _mutation: Some(mutation),
            crypto: self.crypto()?,
            roots: RootNames::Active,
            policy_authority: *authority,
            policy_authority_state: Some(&self.policy_authority),
            publish_policy_authority: false,
            policy_state: std::cell::RefCell::new(None),
            policy_admissions: std::cell::Cell::new(0),
            audit_database_identity: match self.roots {
                RootNames::Active => Arc::as_ptr(&self.db) as usize,
                _ => 0,
            },
            audit_dirty: std::cell::Cell::new(false),
            audit_facts: std::cell::RefCell::new(Vec::new()),
            publication_replay: std::cell::Cell::new(false),
            retirement_proof_revision: std::cell::Cell::new(None),
            retirement_log_stage: std::cell::Cell::new(None),
            reference_source_changes: std::cell::Cell::new(0),
            content_expiry_changed: std::cell::Cell::new(false),
            checkpoint_authority_changed: std::cell::Cell::new(false),
            ephemeral: false,
            group_commit: Some(self.group_commit.clone()),
            mutation_mutex: Some(self.mutation.clone()),
            db_handle: Some(self.db.clone()),
            version_locations_ungrouped: self.version_locations_ungrouped(),
            #[cfg(feature = "work-metrics")]
            touched_tables: Default::default(),
        };
        if let Some(owner) = owner {
            super::checkpoint_fence::require_owner(&tx, owner)?;
        } else {
            super::checkpoint_fence::require_unfenced_writer(&tx.txn)?;
        }
        tx.roots = self.roots;
        Ok(tx)
    }

    /// Barrier transaction ensuring all pending group commits are persisted.
    pub fn sync_durability(&self) -> Result<()> {
        let _mutation = self
            .mutation
            .lock()
            .map_err(|_| Error::Locked("Mutation lock poisoned".into()))?;
        let mut tx = self.db.begin_write().map_err(db_error)?;
        tx.set_durability(KvDurability::Immediate);
        tx.commit().map_err(db_error)?;
        let mut state = self
            .group_commit
            .state
            .lock()
            .map_err(|_| Error::Locked("Group commit state lock poisoned".into()))?;
        state.persisted_epoch = state.current_epoch;
        self.group_commit.condvar.notify_all();
        Ok(())
    }

    pub(super) fn unsealed_write(&self) -> Result<UnsealedWriteTx<'_>> {
        let mutation = self
            .mutation
            .lock()
            .map_err(|_| Error::Locked("Local database mutation lock poisoned".into()))?;
        let transaction = self
            .db
            .begin_write()
            .inspect(|_| {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::MetadataWriteTransaction,
                    1,
                )
            })
            .map_err(db_error)?;
        super::checkpoint_fence::require_unfenced_writer(&transaction)?;
        Ok(UnsealedWriteTx {
            transaction,
            _mutation: mutation,
        })
    }

    /// A view over inactive roots with the same commit coordinator as the active vault.
    pub(in crate::core) fn checkpoint_root_view(
        &self,
        owner: super::checkpoint_fence::Fence,
        closed: bool,
    ) -> Result<Self> {
        let roots = if closed {
            RootNames::Closed(owner.0.generation)
        } else {
            super::checkpoint_fence::require_owner(&self.read()?, &owner)?;
            RootNames::Inactive
        };
        let authority = *self
            .policy_authority
            .read()
            .map_err(|_| Error::Locked("Policy authority lock poisoned".into()))?;
        Ok(Self {
            db: self.db.clone(),
            mutation: self.mutation.clone(),
            group_commit: self.group_commit.clone(),
            crypto: self.crypto.clone(),
            checkpoint_owner: Some(owner),
            roots,
            policy_authority: Arc::new(std::sync::RwLock::new(authority)),
            version_locations_ungrouped: self.version_locations_ungrouped.clone(),
        })
    }

    /// Create a disposable replay database from the verified policy context.
    pub(in crate::core) fn create_checkpoint_verifier(
        file: std::fs::File,
        source: &MetadataStore,
        cache_bytes: usize,
    ) -> Result<Self> {
        let crypto = source
            .shared_crypto()?
            .upgrade()
            .ok_or_else(|| Error::Locked("Checkpoint shadow key is unavailable".into()))?;
        // Copy the already verified process context for the copied policy view.
        // The shadow's future verified context must never mutate the active cache.
        let authority = *source
            .policy_authority
            .read()
            .map_err(|_| Error::Locked("Policy authority lock poisoned".into()))?;
        // Share the cache budget with the resident prefix of the replay database.
        let resident_bytes = cache_bytes / 2;
        let db = KvDatabase::create_redb_verifier(file, cache_bytes, resident_bytes)?;
        let write = db
            .begin_write()
            .inspect(|_| {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::MetadataWriteTransaction,
                    1,
                )
            })
            .map_err(db_error)?;
        for table in Table::ALL {
            write.open_table(table.definition()).map_err(db_error)?;
        }
        super::cas::initialize_tables(&write)?;
        mark_anchor_tables(&write)?;
        mark_reclaimer_table(&write)?;
        super::schema::initialize(
            &write,
            Table::Settings.definition(),
            super::schema::CURRENT_SCHEMA,
        )?;
        timed(RedbCommitDuration, || write.commit())
            .inspect(|_| {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::MetadataCommit,
                    1,
                )
            })
            .map_err(db_error)?;
        super::schema::require(
            &db,
            Table::Settings.definition(),
            super::schema::CURRENT_SCHEMA,
        )?;
        ensure_anchor_tables(&db)?;
        ensure_reclaimer_table(&db)?;
        let read = db
            .begin_read()
            .inspect(|_| {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::MetadataReadTransaction,
                    1,
                )
            })
            .map_err(db_error)?;
        for table in Table::ALL {
            read.open_table(table.definition()).map_err(db_error)?;
        }
        super::cas::require_tables(&read)?;
        drop(read);
        Ok(Self {
            db: Arc::new(db),
            mutation: Arc::default(),
            group_commit: Arc::default(),
            crypto: Some(crypto),
            roots: RootNames::Active,
            checkpoint_owner: None,
            policy_authority: Arc::new(std::sync::RwLock::new(authority)),
            version_locations_ungrouped: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }

    fn policy_authority_fingerprint(
        &self,
        authority: &crate::core::vault::devices::VerifiedPolicyAuthority,
    ) -> Result<[u8; 32]> {
        Ok(self.crypto()?.lookup(
            super::policy_order::AUTHORITY_MAC_DOMAIN,
            authority.commitment(),
        ))
    }

    /// Bind an exclusively owned private generation after its old policy view
    /// has been reset. This consumes the store and never changes the source cache.
    pub(in crate::core) fn with_checkpoint_authority(
        mut self,
        authority: &crate::core::vault::devices::VerifiedPolicyAuthority,
    ) -> Result<Self> {
        let expected = self.policy_authority_fingerprint(authority)?;
        self.policy_authority = Arc::new(std::sync::RwLock::new(Some(expected)));
        Ok(self)
    }

    pub(in crate::core) fn policy_authority_changed(
        &self,
        authority: &crate::core::vault::devices::VerifiedPolicyAuthority,
    ) -> Result<bool> {
        let expected = self.policy_authority_fingerprint(authority)?;
        Ok(self
            .policy_authority
            .read()
            .map_err(|_| Error::Locked("Policy authority lock poisoned".into()))?
            .is_some_and(|known| known != expected))
    }

    /// Initial open derives this context from verified authority, never a local row.
    pub(in crate::core) fn adopt_policy_authority(
        &self,
        authority: &crate::core::vault::devices::VerifiedPolicyAuthority,
    ) -> Result<()> {
        let expected = self.policy_authority_fingerprint(authority)?;
        let _mutation = self
            .mutation
            .lock()
            .map_err(|_| Error::Locked("Local database mutation lock poisoned".into()))?;
        let mut state = self
            .policy_authority
            .write()
            .map_err(|_| Error::Locked("Policy authority lock poisoned".into()))?;
        if state.is_some_and(|known| known != expected) {
            return Err(Error::Corrupted(
                "Policy authority changed without replay".into(),
            ));
        }
        *state = Some(expected);
        Ok(())
    }

    /// The new expectation is private to this writer until its redb commit succeeds.
    pub(in crate::core) fn write_with_policy_authority(
        &self,
        authority: &crate::core::vault::devices::VerifiedPolicyAuthority,
    ) -> Result<WriteTx<'_>> {
        let expected = self.policy_authority_fingerprint(authority)?;
        let mut tx = self.write()?;
        tx.policy_authority = Some(expected);
        tx.publish_policy_authority = true;
        Ok(tx)
    }

    pub(in crate::core) fn write_with_extended_policy_authority(
        &self,
        authority: &crate::core::vault::devices::VerifiedPolicyAuthority,
    ) -> Result<WriteTx<'_>> {
        let expected = self.policy_authority_fingerprint(authority)?;
        let mut tx = self.write()?;
        super::policy_order::preserve_verified_view(&tx)?;
        tx.policy_authority = Some(expected);
        tx.publish_policy_authority = true;
        Ok(tx)
    }

    /// Read the password wrap.
    pub fn get_vault_config(&self) -> Result<Option<VaultConfig>> {
        super::unlock_sources::read_config(self)
    }

    /// Replace the password wrap.
    pub fn put_vault_config(&self, config: &VaultConfig) -> Result<()> {
        super::unlock_sources::write_config(self, config)
    }
}

/// Every record of a segment that a device keeps, for apply and audit.
pub(in crate::core) fn version_records(
    records: &[IndexRecord],
) -> impl Iterator<Item = &VersionRecord> {
    records.iter().filter_map(|record| match record {
        IndexRecord::Version(version) => Some(version),
        _ => None,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use prost::Message;

    #[test]
    fn checkpoint_compaction_repackages_partially_filled_live_pages() -> Result<()> {
        use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
        let root = tempfile::tempdir()?;
        let path = root.path().join("metadata.redb");
        let mut store = MetadataStore::create(&path)?;
        let definition = TableDefinition::<u32, &[u8]>::new("compaction_test");
        let value = [7; 180];
        {
            let redb = store.db.as_redb().unwrap();
            let tx = redb.begin_write().map_err(db_error)?;
            {
                let mut table = tx.open_table(definition).map_err(db_error)?;
                for ordinal in 0..4096u32 {
                    table
                        .insert(ordinal.reverse_bits(), value.as_slice())
                        .map_err(db_error)?;
                }
            }
            tx.commit().map_err(db_error)?;
        }
        // Trigger balanced compaction via redb directly before testing compact_private.
        let before = std::fs::metadata(&path)?.len();
        store.compact_private()?;
        assert!(std::fs::metadata(&path)?.len() <= before);

        let redb = store.db.as_redb().unwrap();
        let tx = redb.begin_read().map_err(db_error)?;
        let table = tx.open_table(definition).map_err(db_error)?;
        assert_eq!(table.len().map_err(db_error)?, 4096);
        for row in table.iter().map_err(db_error)? {
            let (key, stored) = row.map_err(db_error)?;
            assert!(key.value().reverse_bits() < 4096);
            assert_eq!(stored.value(), value);
        }
        Ok(())
    }

    #[test]
    fn grouped_contributions_split_when_inserting_a_descriptor_inside_the_group() -> Result<()> {
        use crate::core::index::checkpoint::ContributionKind;

        let root = tempfile::tempdir()?;
        let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[2; 32], false)?;
        let tx = store.write()?;
        let table = Table::CheckpointContributions;
        let source = [7; 40];
        let position = |kind: ContributionKind, suffix: &[u8]| {
            [source.as_slice(), &[kind as u8], suffix].concat()
        };
        let first = position(ContributionKind::Locators, &1u32.to_be_bytes());
        let last = position(ContributionKind::Positions, &2u32.to_be_bytes());
        let descriptor = position(ContributionKind::SegmentDescriptors, &[]);
        let value = vec![42; 64];

        tx.put_sealed(table, &first, &value)?;
        tx.put_sealed(table, &last, &value)?;
        let member = tx.get_raw(table, &last)?.unwrap();
        assert!(super::super::checkpoint_contributions::is_grouped_member(
            &member
        ));
        tx.put_sealed(table, &descriptor, &value)?;

        let positions: Vec<_> = tx
            .range_raw(table, &source, None, 4)?
            .into_iter()
            .map(|(position, _)| position)
            .collect();
        assert_eq!(positions, [first.clone(), descriptor.clone(), last.clone()]);
        for position in [first, descriptor, last] {
            assert_eq!(
                tx.get_sealed::<Vec<u8>>(table, &position)?,
                Some(value.clone())
            );
        }
        assert_eq!(tx.row_count(table)?, 3);
        tx.commit()?;
        Ok(())
    }

    #[test]
    fn grouped_originals_support_bounded_reads_and_deletion_after_reopen() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("metadata.redb");
        let table = Table::CheckpointMergedOriginals;
        let key = |ordinal: u32| [[7; 40].as_slice(), &ordinal.to_be_bytes()].concat();
        let first = key(1);
        let middle = key(2);
        let last = key(3);
        let value = vec![42; 64];
        {
            let mut store = MetadataStore::create(&path)?;
            store.unlock(&[2; 32], false)?;
            let tx = store.write()?;
            for position in [&first, &last, &middle] {
                tx.put_sealed(table, position, &value)?;
            }
            assert_eq!(tx.row_count(table)?, 3);
            assert_eq!(
                tx.get_sealed::<Vec<u8>>(table, &middle)?,
                Some(value.clone())
            );
            let envelope = tx.get_raw_bounded(table, &middle, 1024)?.unwrap();
            assert!(envelope.starts_with(super::super::checkpoint_pool_group::SEALED_MEMBER));
            assert!(
                tx.get_raw_bounded(table, &middle, envelope.len() - 1)
                    .is_err()
            );
            let positions: Vec<_> = tx
                .range_raw(table, &middle, None, 2)?
                .into_iter()
                .map(|(position, _)| position)
                .collect();
            assert_eq!(positions, [&middle, &last].map(|position| position.clone()));
            assert_eq!(tx.next_merged_original_key(&first)?, Some(middle.clone()));
            assert_eq!(
                tx.last_raw(table, &middle, &middle)?
                    .map(|(position, _)| position),
                Some(middle.clone())
            );
            tx.delete_raw(table, &middle)?;
            tx.put_raw(table, &middle, &envelope)?;
            assert_eq!(tx.row_count(table)?, 3);
            assert_eq!(
                tx.get_sealed::<Vec<u8>>(table, &middle)?,
                Some(value.clone())
            );
            tx.commit()?;
        }
        let mut store = MetadataStore::open(&path)?;
        store.unlock(&[2; 32], false)?;
        let tx = store.write()?;
        tx.delete_raw(table, &first)?;
        assert_eq!(tx.row_count(table)?, 2);
        assert!(tx.get_raw(table, &first)?.is_none());
        let replacement = vec![43; 2048];
        tx.put_sealed(table, &middle, &replacement)?;
        assert_eq!(tx.row_count(table)?, 2);
        assert_eq!(tx.get_sealed::<Vec<u8>>(table, &middle)?, Some(replacement));
        assert_eq!(tx.get_sealed::<Vec<u8>>(table, &last)?, Some(value));
        tx.commit()?;
        Ok(())
    }

    #[test]
    fn segment_source_tables_store_original_bytes_directly() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[2; 32], false)?;
        let wire = include_bytes!("../../../tests/core/vectors/segment.cfs").to_vec();
        let header = crate::core::index::segment::verify_signature(&wire)?;
        let key = segment_key(&header.device, header.seq);
        let tx = store.write()?;
        for table in [
            Table::Segments,
            Table::BootstrapSources,
            Table::AuthoritySegments,
        ] {
            tx.put_plain(table, &key, &wire)?;
            assert_eq!(tx.get_raw(table, &key)?.as_deref(), Some(wire.as_slice()));
            assert_eq!(tx.get_plain::<Vec<u8>>(table, &key)?, Some(wire.clone()));
            assert!(tx.put_plain(table, &[0; 40], &wire).is_err());
        }
        tx.commit()?;
        Ok(())
    }

    #[cfg(feature = "work-metrics")]
    #[test]
    fn committed_table_touches_are_distinct_and_exclude_aborts() -> Result<()> {
        let name = "core::storage::metadata_store::tests::committed_table_touches_are_distinct_and_exclude_aborts";
        if std::env::var("CIPHERFS_TABLE_WORK_CHILD").as_deref() != Ok(name) {
            let output = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", name, "--nocapture", "--test-threads=1"])
                .env("CIPHERFS_TABLE_WORK_CHILD", name)
                .output()?;
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return Ok(());
        }
        let root = tempfile::tempdir()?;
        let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[2; 32], false)?;
        // Removing an existing key writes its table; removing a missing key does not.
        let seed = store.write()?;
        seed.put_raw(Table::StoreMarks, b"present", b"value")?;
        seed.commit()?;
        let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        {
            let tx = store.write()?;
            tx.put_raw(Table::Settings, b"aborted", b"value")?;
        }
        let tx = store.write()?;
        tx.put_raw(Table::Settings, b"first", b"value")?;
        tx.put_raw(Table::Settings, b"second", b"value")?;
        tx.remove_raw(Table::StoreMarks, b"present")?;
        tx.commit()?;
        let work = measurement.finish();
        assert_eq!(work.metadata_commit_count, 1);
        assert_eq!(work.metadata_tables_touched_count, 2);
        let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        let tx = store.write()?;
        tx.remove_raw(Table::StoreMarks, b"missing")?;
        tx.commit()?;
        assert_eq!(measurement.finish().metadata_tables_touched_count, 0);
        Ok(())
    }

    #[test]
    fn schema_is_new_only_and_existing_invalid_schema_is_never_repaired() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("schema-index.redb");
        let store = MetadataStore::create(&path)?;
        assert!(matches!(
            MetadataStore::create(&path),
            Err(Error::AlreadyExists(_))
        ));
        super::super::schema::require(
            &store.db,
            Table::Settings.definition(),
            super::super::schema::CURRENT_SCHEMA,
        )?;
        drop(store);
        let invalid = [
            crate::core::wire::metadata_generated::DatabaseSchema { schema: None }.encode_to_vec(),
            crate::core::wire::metadata_generated::DatabaseSchema { schema: Some(0) }
                .encode_to_vec(),
            crate::core::wire::metadata_generated::DatabaseSchema { schema: Some(6) }
                .encode_to_vec(),
            vec![0],
        ];
        for bytes in invalid {
            let db = KvDatabase::open_redb(&path).map_err(db_error)?;
            let tx = db.begin_write().map_err(db_error)?;
            tx.open_table(Table::Settings.definition())
                .map_err(db_error)?
                .insert(super::super::schema::SCHEMA_KEY, bytes.as_slice())
                .map_err(db_error)?;
            tx.commit().map_err(db_error)?;
            drop(db);
            assert!(MetadataStore::open(&path).is_err());
            let db = KvDatabase::open_redb(&path).map_err(db_error)?;
            let tx = db.begin_read().map_err(db_error)?;
            let table = tx
                .open_table(Table::Settings.definition())
                .map_err(db_error)?;
            let value = crate::core::wire::required(
                table
                    .get(super::super::schema::SCHEMA_KEY)
                    .map_err(db_error)?,
                "schema test row",
            )?;
            assert_eq!(value.value(), bytes.as_slice());
        }
        let db = KvDatabase::open_redb(&path).map_err(db_error)?;
        let tx = db.begin_write().map_err(db_error)?;
        tx.open_table(Table::Settings.definition())
            .map_err(db_error)?
            .remove(super::super::schema::SCHEMA_KEY)
            .map_err(db_error)?;
        tx.commit().map_err(db_error)?;
        drop(db);
        assert!(matches!(
            MetadataStore::open(&path),
            Err(Error::Corrupted(_))
        ));
        let db = KvDatabase::open_redb(&path).map_err(db_error)?;
        let tx = db.begin_read().map_err(db_error)?;
        assert!(
            tx.open_table(Table::Settings.definition())
                .map_err(db_error)?
                .get(super::super::schema::SCHEMA_KEY)
                .map_err(db_error)?
                .is_none()
        );
        drop(tx);
        drop(db);
        let missing_path = directory.path().join("missing-settings.redb");
        let missing = MetadataStore::create(&missing_path)?;
        let tx = missing.db.begin_write().map_err(db_error)?;
        tx.delete_table(Table::Settings.definition().name())
            .map_err(db_error)?;
        tx.commit().map_err(db_error)?;
        drop(missing);
        assert!(matches!(
            MetadataStore::open(&missing_path),
            Err(Error::Corrupted(_))
        ));
        let db = KvDatabase::open_redb(&missing_path).map_err(db_error)?;
        assert!(
            db.begin_read()
                .map_err(db_error)?
                .open_table(Table::Settings.definition())
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn cached_segment_formats_are_required_and_rejected_without_verified_barriers() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = MetadataStore::create(directory.path().join("index.redb")).unwrap();
        store.unlock(&[9; 32], false).unwrap();
        let tx = store.write().unwrap();
        let device = DeviceId([2; 32]);
        let key = segment_key(&device, 1);
        let meta = SegmentMeta {
            epoch: KeyEpoch([0; 32]),
            prev: None,
            hash: [3; 32],
            len: 10,
            time_ms: 5,
            deps: Vec::new(),
            batch: None,
            format: crate::core::wire::LOCAL_MAX_FORMAT,
        };
        tx.put_plain(Table::SegmentMeta, &key, &meta).unwrap();
        assert_eq!(tx.segment_meta(&device, 1).unwrap(), Some(meta.clone()));
        let original = meta.to_protobuf().unwrap();
        for format in [0u32, 2] {
            let mut changed = meta.clone();
            changed.format = format;
            assert!(matches!(
                changed.validate_format(),
                Err(Error::Corrupted(_))
            ));
            assert!(tx.put_plain(Table::SegmentMeta, &key, &changed).is_err());
            assert_eq!(tx.segment_meta(&device, 1).unwrap(), Some(meta.clone()));
            let mut corrupt = original.clone();
            corrupt.format = format;
            tx.put_raw(Table::SegmentMeta, &key, &corrupt.encode_to_vec())
                .unwrap();
            assert!(matches!(
                tx.segment_meta(&device, 1),
                Err(Error::Corrupted(_))
            ));
            assert!(matches!(
                tx.get_plain::<SegmentMeta>(Table::SegmentMeta, &key),
                Err(Error::Corrupted(_))
            ));
            tx.put_plain(Table::SegmentMeta, &key, &meta).unwrap();
        }
        let mut absent = original;
        absent.format = 0;
        tx.put_raw(Table::SegmentMeta, &key, &absent.encode_to_vec())
            .unwrap();
        assert!(matches!(
            tx.segment_meta(&device, 1),
            Err(Error::Corrupted(_))
        ));
    }

    fn append_unknown_variant_field(body: &[u8], unknown_field: &[u8]) -> Vec<u8> {
        let mut remaining = body;
        let tag = prost::encoding::decode_varint(&mut remaining).unwrap();
        let tag_length = body.len() - remaining.len();
        let length =
            usize::try_from(prost::encoding::decode_varint(&mut remaining).unwrap()).unwrap();
        assert_eq!(tag & 7, 2);
        assert!(matches!(tag >> 3, 1 | 65));
        assert_eq!(length, remaining.len());
        // Preserve the variant key and every original inner byte; only its length changes.
        let mut output = body[..tag_length].to_vec();
        prost::encoding::encode_varint(
            u64::try_from(length + unknown_field.len()).unwrap(),
            &mut output,
        );
        output.extend_from_slice(remaining);
        output.extend_from_slice(unknown_field);
        output
    }

    #[test]
    fn original_record_bodies_survive_sealed_database_reopening() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("index.redb");
        let mut store = MetadataStore::create(&path).unwrap();
        store.unlock(&[9; 32], false).unwrap();
        let device = crate::core::crypto::DeviceKey::from_seed(&[2; 32])
            .unwrap()
            .device_id();
        let record = VersionRecord::new(
            FileId([7; 16]),
            vec![],
            "synthetic-file".into(),
            crate::core::index::VersionBody::FileTombstone,
        )
        .unwrap();
        let mut raw_body = record.original_body().body().to_vec();
        raw_body.extend_from_slice(&[0xa0, 0x06, 0x2a]);
        let padded_body = HashedBytes::new(raw_body);
        let padded_id = VersionId(blake3::derive_key(
            crate::core::format::labels::VERSION_ID,
            padded_body.body(),
        ));
        let record = VersionRecord::from_original_with_file(
            padded_id,
            padded_body,
            crate::core::wire::VersionFile::Local(record.file),
            &crate::core::index::manifest::NoPages,
        )
        .unwrap();
        let body =
            crate::core::index::encode_record_body(&IndexRecord::Version(record.clone()), device)
                .unwrap()
                .body()
                .to_vec();
        let version = StoredVersion {
            epoch: KeyEpoch([0; 32]),
            record,
            device,
            seq: 1,
            ordinal: 0,
            time_ms: 5,
            original_record_body: HashedBytes::new(body.clone()),
        };
        let event_record =
            IndexRecord::RetentionPolicy(crate::core::index::RetentionPolicy::default());
        let event_body = append_unknown_variant_field(
            crate::core::index::encode_record_body(&event_record, device)
                .unwrap()
                .body(),
            &[0xa0, 0x06, 0x2b],
        );
        let event = crate::core::index::apply::IndexEvent {
            record: event_record,
            record_body: HashedBytes::new(event_body.clone()),
            device,
            seq: 1,
            time_ms: 5,
            ordinal: 1,
        };
        let tx = store.write().unwrap();
        tx.put_version(&version).unwrap();
        tx.retain_version_input(&version).unwrap();
        tx.put_index_event(&event).unwrap();
        tx.commit().unwrap();
        drop(store);

        let mut store = MetadataStore::open(&path).unwrap();
        store.unlock(&[9; 32], false).unwrap();
        let tx = store.read().unwrap();
        let restored = tx.version(&version.record.id).unwrap().unwrap();
        assert_eq!(restored.original_record_body.body(), body.as_slice());
        let replay: StoredVersion = tx.retained_version(&version.record.id).unwrap().unwrap();
        replay.validate_original().unwrap();
        assert_eq!(replay.original_record_body.body(), body.as_slice());
        let restored_event: crate::core::index::apply::IndexEvent = tx
            .get_sealed(Table::AuthorityInputs, &event.key())
            .unwrap()
            .unwrap();
        restored_event.validate_original().unwrap();
        assert_eq!(restored_event.record_body.body(), event_body.as_slice());
        drop(tx);

        let tx = store.write().unwrap();
        let mut changed = restored;
        changed.record.path.push_str("-changed");
        assert!(tx.put_version(&changed).is_err());
        assert!(tx.retain_version_input(&changed).is_err());
        let mut changed_event = restored_event;
        if let IndexRecord::RetentionPolicy(policy) = &mut changed_event.record {
            policy.grace_ms += crate::core::index::retirement::DAY_MS;
        }
        assert!(tx.put_index_event(&changed_event).is_err());
        assert!(
            tx.put_sealed(Table::Versions, &changed.record.id.0, &changed)
                .is_err()
        );
        // A corrupted, correctly sealed raw row is also rejected during decoding.
        let mut stored: crate::core::wire::metadata_generated::LocalVersionInput =
            crate::core::wire::decode_message(
                &crate::core::storage::entry_store::VersionInput(version.clone())
                    .encode_wire()
                    .unwrap(),
            )
            .unwrap();
        let path_offset = body
            .windows(version.record.path.len())
            .position(|candidate| candidate == version.record.path.as_bytes())
            .unwrap();
        stored.original_record[path_offset] ^= 1;
        let key = crate::core::storage::entry_store::version_key(
            &version.record.file,
            &version.record.id,
        );
        let plaintext = stored.encode_to_vec();
        let sealed = tx
            .crypto()
            .seal(Table::Versions.name(), &key, &plaintext)
            .unwrap();
        tx.put_raw(Table::Versions, &key, &sealed).unwrap();
        assert!(tx.version(&version.record.id).is_err());
    }

    #[test]
    fn config_round_trips_and_rejects_truncation() {
        let config = VaultConfig {
            password_wrap: vec![1; 80],
            recovery_wrap: vec![],
            recovery_pk: None,
            nonce: vec![2; 24],
            salt: b"synthetic-salt".to_vec(),
            argon2_m_cost: 64,
            argon2_t_cost: 2,
            argon2_parallelism: 3,
            encryption_algorithm: EncryptionAlgorithm::XChaCha20Poly1305,
            kdf_algorithm: crate::core::crypto::KdfAlgorithm::Argon2id,
        };
        let bytes = config.password_source().unwrap().encode_to_vec();
        assert_eq!(
            VaultConfig::from_password_source(crate::core::wire::decode_message(&bytes).unwrap())
                .unwrap()
                .password_source()
                .unwrap()
                .encode_to_vec(),
            bytes
        );
        for length in 0..bytes.len() {
            let decoded = crate::core::wire::decode_message::<
                crate::core::wire::metadata_generated::LocalPasswordUnlock,
            >(&bytes[..length]);
            assert!(
                decoded.is_err() || VaultConfig::from_password_source(decoded.unwrap()).is_err()
            );
        }
        let mut extended = bytes;
        extended.push(0);
        assert!(
            crate::core::wire::decode_message::<
                crate::core::wire::metadata_generated::LocalPasswordUnlock,
            >(&extended)
            .is_err()
        );
    }

    #[test]
    fn sealed_values_require_the_local_key() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("index.redb");
        let mut store = MetadataStore::create(&path).unwrap();
        store.unlock(&[9; 32], false).unwrap();
        let tx = store.write().unwrap();
        tx.put_identity(&Identity {
            trust_anchor: crate::core::index::TrustAnchor {
                vault_id: VaultId([1; 16]),
                genesis_device: crate::core::crypto::DeviceKey::from_seed(&[2; 32])
                    .unwrap()
                    .device_id(),
                genesis_hash: [0; 32],
            },
            vault_id: VaultId([1; 16]),
            genesis_key_epoch: KeyEpoch([1; 32]),
            device_seed: [2; 32],
            device_name: "private-name".into(),
        })
        .unwrap();
        crate::core::storage::namespace_index::add_live(
            &tx,
            "sensitive-parent/sensitive-child.txt",
            FileId([3; 16]),
            false,
        )
        .unwrap();
        tx.commit().unwrap();
        drop(store);
        let disk = std::fs::read(&path).unwrap();
        for secret in [
            &b"sensitive-parent/sensitive-child.txt"[..],
            b"sensitive-parent",
            b"sensitive-child.txt",
            b"private-name",
            &[2; 32],
        ] {
            assert!(!disk.windows(secret.len()).any(|window| window == secret));
        }
        let mut store = MetadataStore::open(&path).unwrap();
        assert!(store.unlock(&[8; 32], true).is_err());
        store.unlock(&[9; 32], true).unwrap();
        let tx = store.read().unwrap();
        assert_eq!(
            tx.path_entry("sensitive-parent/sensitive-child.txt")
                .unwrap()
                .unwrap()
                .files,
            vec![FileId([3; 16])]
        );
    }
}

#[cfg(test)]
mod golden_member_reopen_tests {
    use super::*;
    use prost::Message;

    #[test]
    fn sealed_member_original_admission_survives_real_close_and_reopen()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("synthetic-members.redb");
        let seed = zeroize::Zeroizing::new([0x63; 32]);
        let key = crate::core::crypto::DeviceKey::from_seed(&seed)?;
        let local_key = zeroize::Zeroizing::new([0x74; 32]);
        let original = MemberRecord {
            owner_label: "default".into(),
            access_role: crate::core::index::AccessRole::ReadWrite,
            device: key.device_id(),
            name: "synthetic admission".into(),
            kx_pk: key.kx_public(),
            role: crate::core::index::Role::Full,
            added_by: key.device_id(),
            sealed_epoch_key_bundle: vec![],
            recovery_proof: vec![],
            enrollment_epoch: KeyEpoch([0; 32]),
            max_format: 1,
            readable_content_schemes: None,
        };
        let mut raw_member =
            crate::core::wire::records::member_to_proto(&original)?.encode_to_vec();
        raw_member.extend_from_slice(&[0x98, 0x06, 0x07]);
        let mut record = vec![0x8a, 0x01];
        prost::encoding::encode_varint(u64::try_from(raw_member.len())?, &mut record);
        record.extend_from_slice(&raw_member);
        let admission = HashedBytes::new(record);
        crate::core::index::validate_member_admission(&admission, &original)?;
        let mut current = original.clone();
        current.name = "synthetic current".into();
        current.role = crate::core::index::Role::Partial;
        current.max_format = 2;
        let mut store = MetadataStore::create(&path)?;
        store.unlock(&local_key, false)?;
        let tx = store.write()?;
        tx.put_member(&original, &admission)?;
        tx.commit()?;
        let tx = store.write()?;
        tx.put_member(&current, &admission)?;
        tx.commit()?;
        drop(store);
        let mut store = MetadataStore::open(&path)?;
        store.unlock(&local_key, false)?;
        let tx = store.read()?;
        let restored: MemberState = tx
            .get_sealed(Table::Members, &key.device_id().0)?
            .ok_or("synthetic reopened member missing")?;
        assert_eq!(restored.admission_body, admission);
        assert_eq!(restored.member, current);
        let IndexRecord::Member(admitted) =
            crate::core::index::decode_record_body(&restored.admission_body, key.device_id())?
        else {
            return Err("synthetic admission changed variant".into());
        };
        assert_eq!(admitted, original);
        drop(tx);
        let tx = store.write()?;
        let mut changed_immutable = current;
        changed_immutable.kx_pk[0] ^= 1;
        assert!(tx.put_member(&changed_immutable, &admission).is_err());
        Ok(())
    }
}

#[cfg(test)]
mod checkpoint_shadow_context_tests {
    use super::*;

    #[test]
    fn checkpoint_shadow_inherits_verified_policy_context_without_sharing_its_mutable_cache()
    -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut source = MetadataStore::create(root.path().join("source.redb"))?;
        source.unlock(&[7; 32], false)?;
        // Model the process cache after the normal verified-authority factory.
        *source.policy_authority.write().map_err(db_error)? = Some([91; 32]);
        let file = std::fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(root.path().join("shadow.redb"))?;
        let shadow = MetadataStore::create_checkpoint_verifier(file, &source, 1024 * 1024)?;
        assert_eq!(shadow.read()?.policy_authority(), Some([91; 32]));
        *shadow.policy_authority.write().map_err(db_error)? = Some([92; 32]);
        assert_eq!(shadow.read()?.policy_authority(), Some([92; 32]));
        assert_eq!(source.read()?.policy_authority(), Some([91; 32]));
        Ok(())
    }
}

#[cfg(test)]
mod reference_generation_flush_tests {
    use super::*;
    #[test]
    fn checkpoint_capture_flushes_reference_generation_once_before_commit() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[5; 32], false)?;
        let tx = store.write()?;
        let mut key = [7; 69];
        key[32] = 1;
        tx.put_sealed(
            Table::UnitRefs,
            &key,
            &crate::core::wire::metadata_generated::LocalUnitReference {
                kind: crate::core::wire::metadata_generated::LocalUnitReferenceKind::SharedVersion
                    as i32,
            },
        )?;
        tx.flush_reference_source_generation()?;
        let first = tx
            .get_sealed::<super::super::reference_repair::Generation>(
                Table::Settings,
                super::super::reference_repair::SOURCE_GENERATION_KEY,
            )?
            .unwrap()
            .0;
        tx.flush_reference_source_generation()?;
        assert_eq!(first, 1);
        tx.commit()?;
        assert_eq!(
            store
                .read()?
                .get_sealed::<super::super::reference_repair::Generation>(
                    Table::Settings,
                    super::super::reference_repair::SOURCE_GENERATION_KEY
                )?
                .unwrap()
                .0,
            first
        );
        Ok(())
    }

    #[test]
    fn dirty_check_skips_rewriting_unchanged_values() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("dirty_check.redb");
        let mut store = MetadataStore::create(&path)?;
        store.unlock(&[1; 32], false)?;

        let tx = store.write()?;
        let key = b"test_key";
        let val = b"test_val";
        tx.put_raw(Table::Settings, key, val)?;
        assert!(tx.audit_dirty.get());
        tx.commit()?;

        let tx = store.write()?;
        assert!(!tx.audit_dirty.get());
        tx.put_raw(Table::Settings, key, val)?;
        // Writing identical value does not mark transaction dirty
        assert!(!tx.audit_dirty.get());
        tx.commit()?;

        Ok(())
    }

    #[test]
    fn group_commit_coalesces_concurrent_transactions() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("group_commit.redb");
        let mut store = MetadataStore::create(&path)?;
        store.unlock(&[2; 32], false)?;

        let store_arc = Arc::new(store);
        let mut handles = Vec::new();
        for i in 0..8u8 {
            let s = store_arc.clone();
            handles.push(std::thread::spawn(move || -> Result<()> {
                let tx = s.write()?;
                let key = [b'k', i];
                let val = [b'v', i];
                tx.put_raw(Table::Settings, &key, &val)?;
                tx.commit()
            }));
        }

        for h in handles {
            h.join().unwrap()?;
        }

        store_arc.sync_durability()?;

        let read_tx = store_arc.read()?;
        for i in 0..8u8 {
            let key = [b'k', i];
            let val = [b'v', i];
            assert_eq!(read_tx.get_raw(Table::Settings, &key)?, Some(val.to_vec()));
        }

        Ok(())
    }
    #[test]
    fn anchor_tables_upgrade_once_and_reject_missing_lock_table() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("anchor_tables.redb");
        let store = MetadataStore::create(&path)?;
        let tx = store.db.begin_write().map_err(db_error)?;
        for table in ANCHOR_TABLES {
            tx.delete_table(table.definition().name())
                .map_err(db_error)?;
        }
        {
            let mut settings = tx
                .open_table(Table::Settings.definition())
                .map_err(db_error)?;
            settings.remove(ANCHOR_TABLE_MARKER).map_err(db_error)?;
        }
        tx.commit().map_err(db_error)?;
        drop(store);
        let store = MetadataStore::open(&path)?;
        let tx = store.db.begin_write().map_err(db_error)?;
        tx.delete_table(Table::AnchorLocks.definition().name())
            .map_err(db_error)?;
        tx.commit().map_err(db_error)?;
        drop(store);
        assert!(matches!(
            MetadataStore::open(&path),
            Err(Error::Corrupted(_))
        ));
        Ok(())
    }

    #[test]
    fn reclaimer_table_upgrades_once_and_rejects_a_missing_table() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("reclaimer_table.redb");
        let store = MetadataStore::create(&path)?;
        let tx = store.db.begin_write().map_err(db_error)?;
        tx.delete_table(Table::StoreReclaimers.definition().name())
            .map_err(db_error)?;
        {
            let mut settings = tx
                .open_table(Table::Settings.definition())
                .map_err(db_error)?;
            settings.remove(RECLAIMER_TABLE_MARKER).map_err(db_error)?;
        }
        tx.commit().map_err(db_error)?;
        drop(store);
        let store = MetadataStore::open(&path)?;
        let tx = store.db.begin_write().map_err(db_error)?;
        tx.delete_table(Table::StoreReclaimers.definition().name())
            .map_err(db_error)?;
        tx.commit().map_err(db_error)?;
        drop(store);
        assert!(matches!(
            MetadataStore::open(&path),
            Err(Error::Corrupted(_))
        ));
        Ok(())
    }
}
