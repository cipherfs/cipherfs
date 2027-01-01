//! Owner-facing metadata pages preserve complete current Core views.
//!
//! Core continuations are typed values with scope bindings. Authentication of
//! their serialized bytes belongs to the signed transport wrapper, not Core.

#[cfg(feature = "sync")]
#[path = "../sync/support/configured_store.rs"]
mod configured_store;
#[cfg(feature = "sync")]
#[path = "../sync/support/retirement_anchors.rs"]
mod retirement_anchors;

use cipherfs::core::index::retirement::DAY_MS;
use cipherfs::core::{
    Clock, ConflictContinuation, ConflictInfo, ConflictKind, EntryContinuation, EntryInfo,
    EntryKind, Error, FileId, ImportOutcome, MAX_PAGE_ENTRIES, OnlyLocalContinuation,
    RetirementContinuation, RetirementInfo, RetirementState, TrashContinuation, Vault,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error as StdError,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

type TestResult<T = ()> = Result<T, Box<dyn StdError>>;
type PageBatch<T, C> = (Vec<T>, Option<C>);

const BASE_EPOCH_MS: u64 = 4_000_000_000_000;
const ITEMS: usize = 37;

struct TestClock(AtomicU64);

impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

impl TestClock {
    fn set(&self, time_epoch_ms: u64) {
        self.0.store(time_epoch_ms, Ordering::SeqCst);
    }
}

fn clock() -> Arc<TestClock> {
    Arc::new(TestClock(AtomicU64::new(BASE_EPOCH_MS)))
}

fn second_device(root: &Path, first: &Vault) -> TestResult<Vault> {
    let pending = cipherfs::core::vault::PendingDevice::new("page-test-peer")?;
    let request = pending.request()?;
    let bundle = first.enroll_device(&request)?;
    Ok(pending.complete(
        root.join("peer"),
        "password",
        &bundle,
        cipherfs::core::LogicalArtifactLimits::default(),
    )?)
}

// The existing conflict fixtures exchange authenticated segments directly.
// Merely registering a ciphertext source does not fetch any file content.
fn exchange(left: &Vault, right: &Vault) -> TestResult {
    left.add_content_source(right.cached_ciphertext_source()?)?;
    right.add_content_source(left.cached_ciphertext_source()?)?;
    for _ in 0..32 {
        let mut progress = false;
        for (from, to) in [(left, right), (right, left)] {
            let frontier: Vec<_> = to
                .local_frontier()?
                .into_iter()
                .map(|segment| (segment.device, segment.seq))
                .collect();
            for (_, bytes) in from.export_segments_since(&frontier)? {
                if to.import_segment(&bytes)? == ImportOutcome::Imported {
                    progress = true;
                }
            }
        }
        if !progress {
            assert_eq!(left.local_frontier()?, right.local_frontier()?);
            return Ok(());
        }
    }
    Err("fixture segment exchange did not converge".into())
}

fn acknowledge(vault: &Vault) -> TestResult {
    vault.flush_pending_records()?;
    let device = vault.device_id()?;
    let seq = vault
        .local_frontier()?
        .into_iter()
        .find(|segment| segment.device == device)
        .ok_or("fixture has no local publication")?
        .seq;
    Ok(vault.mark_published(seq)?)
}

fn collect<T, C: Serialize>(
    limit: usize,
    mut fetch: impl FnMut(Option<&C>) -> cipherfs::core::Result<PageBatch<T, C>>,
) -> TestResult<Vec<T>> {
    let mut continuation = None;
    let mut output = Vec::new();
    for _ in 0..4096 {
        let (entries, next) = fetch(continuation.as_ref())?;
        assert!(entries.len() <= limit);
        if next.is_some() {
            assert!(!entries.is_empty(), "a continuing page must advance");
        }
        if let (Some(previous), Some(next)) = (&continuation, &next) {
            assert_ne!(serde_json::to_value(previous)?, serde_json::to_value(next)?);
        }
        output.extend(entries);
        if next.is_none() {
            return Ok(output);
        }
        continuation = next;
    }
    Err("page traversal did not terminate within the fixture bound".into())
}

fn round_trip<C: Serialize + DeserializeOwned>(cursor: &C) -> TestResult<C> {
    let bytes = serde_json::to_vec(cursor)?;
    let decoded = serde_json::from_slice(&bytes)?;
    assert_eq!(serde_json::to_vec(&decoded)?, bytes);
    Ok(decoded)
}

fn replace_field<C: Serialize + DeserializeOwned>(
    cursor: &C,
    field: &str,
    value: Value,
) -> TestResult<C> {
    let mut encoded = serde_json::to_value(cursor)?;
    *encoded.get_mut(field).ok_or("cursor field is missing")? = value;
    Ok(serde_json::from_value(encoded)?)
}

fn foreign_binding<C: Serialize + DeserializeOwned>(cursor: &C, other: &Vault) -> TestResult<C> {
    replace_field(cursor, "vault_id", serde_json::to_value(other.vault_id()?)?)
}

fn reject_malformed_field<C: Serialize + DeserializeOwned>(cursor: &C, field: &str) -> TestResult {
    let mut encoded = serde_json::to_value(cursor)?;
    *encoded.get_mut(field).ok_or("cursor field is missing")? =
        Value::String("invalid-typed-value".into());
    assert!(serde_json::from_value::<C>(encoded).is_err());
    Ok(())
}

fn sort_entries(entries: &mut [EntryInfo]) {
    entries.sort_by(|left, right| (&left.path, left.kind).cmp(&(&right.path, right.kind)));
}

#[test]
fn subtree_pages_preserve_recursive_shadowed_entries_and_maximum_page_boundary() -> TestResult {
    let root = tempfile::tempdir()?;
    let vault_path = root.path().join("vault");
    let a = Vault::create(&vault_path, "password")?;
    let b = second_device(root.path(), &a)?;
    a.create_directory("empty")?;
    a.create_directory("empty/local")?;
    a.write_file("same", b"left")?;
    b.write_file("same", b"right")?;
    b.write_file("same/child", b"derived directory")?;
    // DFS order differs from global path order for these sibling names.
    a.write_file("ordered/a/child", b"nested")?;
    a.write_file("ordered/a.txt", b"sibling")?;
    for index in 0..MAX_PAGE_ENTRIES + 7 {
        a.write_file(&format!("dense/nested/item-{index:04}"), b"body")?;
    }
    exchange(&a, &b)?;
    assert_eq!(a.list_entries_in_subtree("empty")?.len(), 2);
    // Explicit empty directories synchronize to the other device.
    assert_eq!(b.list_entries_in_subtree("empty")?.len(), 2);

    for vault in [&a, &b] {
        vault.flush_pending_records()?;
        let frontier = vault.local_frontier()?;
        for scope in ["", "/", "dense", "dense/nested"] {
            let mut expected = vault.list_entries_in_subtree(scope)?;
            sort_entries(&mut expected);
            assert!(expected.len() > MAX_PAGE_ENTRIES);
            for limit in [31, MAX_PAGE_ENTRIES] {
                let actual = collect(limit, |after| {
                    let page = vault.list_entries_in_subtree_page(scope, limit, after)?;
                    Ok((page.entries, page.continuation))
                })?;
                let identities: BTreeSet<_> = actual
                    .iter()
                    .map(|entry| (&entry.path, entry.kind))
                    .collect();
                assert_eq!(identities.len(), actual.len());
                assert_eq!(actual, expected);
            }
        }
        for scope in ["same", "ordered", "empty", "same/child", "missing"] {
            let mut expected = vault.list_entries_in_subtree(scope)?;
            sort_entries(&mut expected);
            let actual = collect(1, |after| {
                let page = vault.list_entries_in_subtree_page(scope, 1, after)?;
                Ok((page.entries, page.continuation))
            })?;
            assert_eq!(actual, expected);
        }
        let root_entries = vault.list_entries_in_subtree("")?;
        let shadowed: Vec<_> = root_entries
            .iter()
            .filter(|entry| entry.path == "same")
            .collect();
        assert_eq!(shadowed.len(), 2);
        assert!(shadowed.iter().all(|entry| entry.conflict_count == 2));
        let subtree = vault.list_entries_in_subtree("same")?;
        assert!(
            subtree
                .iter()
                .any(|entry| entry.path == "same" && entry.kind == EntryKind::Directory)
        );
        assert!(
            !subtree
                .iter()
                .any(|entry| entry.path == "same" && entry.kind == EntryKind::File)
        );
        assert_eq!(vault.local_frontier()?, frontier);
    }

    let first = a.list_entries_in_subtree_page("/", 1, None)?;
    let cursor: EntryContinuation =
        round_trip(&first.continuation.ok_or("expected subtree cursor")?)?;
    let other = Vault::create(root.path().join("other"), "password")?;
    assert!(matches!(
        a.list_entries_in_subtree_page("dense", 1, Some(&cursor)),
        Err(Error::InvalidConfig(_))
    ));
    assert!(a.list_page("", 1, Some(&cursor)).is_err());
    assert!(a.list_file_entries_page("", 1, Some(&cursor)).is_err());
    assert!(
        other
            .list_entries_in_subtree_page("", 1, Some(&cursor))
            .is_err()
    );
    let forged = foreign_binding(&cursor, &other)?;
    assert!(
        a.list_entries_in_subtree_page("", 1, Some(&forged))
            .is_err()
    );
    reject_malformed_field(&cursor, "after_kind")?;
    for limit in [0, MAX_PAGE_ENTRIES + 1, usize::MAX] {
        assert!(matches!(
            a.list_entries_in_subtree_page("", limit, None),
            Err(Error::InvalidConfig(_))
        ));
    }
    let mut expected = a.list_entries_in_subtree("")?;
    sort_entries(&mut expected);
    a.close()?;
    let reopened = Vault::open(&vault_path, "password")?;
    // A value continuation survives reopen and permits a different page size.
    let mut actual = first.entries;
    actual.extend(collect(MAX_PAGE_ENTRIES, |after| {
        let page =
            reopened.list_entries_in_subtree_page("", MAX_PAGE_ENTRIES, after.or(Some(&cursor)))?;
        Ok((page.entries, page.continuation))
    })?);
    assert_eq!(actual, expected);
    Ok(())
}

#[test]
fn trash_pages_preserve_complete_aggregates_and_same_path_file_directory_groups() -> TestResult {
    let root = tempfile::tempdir()?;
    let clock = clock();
    let vault = Vault::create_with_clock(root.path().join("vault"), "password", clock.clone())?;
    let mut expected_groups = BTreeMap::new();
    for index in 0..ITEMS {
        let group = format!("trash/group-{index:02}");
        let first = format!("first-{index:02}");
        let second = format!("second-{index:02}");
        for (offset, (suffix, body)) in [
            ("a", first.as_bytes()),
            ("nested/b", second.as_bytes()),
            ("empty", b"".as_slice()),
        ]
        .into_iter()
        .enumerate()
        {
            let path = format!("{group}/{suffix}");
            vault.write_file(&path, body)?;
            clock.set(BASE_EPOCH_MS + 1000 + index as u64 * 10 + offset as u64);
            vault.delete_file(&path)?;
        }
        let latest = vault
            .file_history(&format!("{group}/empty"))?
            .into_iter()
            .find(|version| version.is_current && version.is_tombstone)
            .ok_or("fixture deletion is not current")?
            .time_ms;
        expected_groups.insert(group, ((first.len() + second.len()) as u64, latest));
    }
    vault.write_file("trash/same", b"file")?;
    vault.delete_file("trash/same")?;
    vault.write_file("trash/same/child", b"child")?;
    vault.delete_file("trash/same/child")?;
    vault.write_file("trash2/outside", b"literal prefix neighbor")?;
    vault.delete_file("trash2/outside")?;

    vault.flush_pending_records()?;

    let frontier = vault.local_frontier()?;
    let expected = vault.list_trash("trash")?;
    assert_eq!(expected.len(), ITEMS + 2);
    for (path, (size_bytes, deleted_ms)) in expected_groups {
        let entry = expected
            .iter()
            .find(|entry| entry.path == path)
            .ok_or("missing trash group")?;
        assert_eq!(entry.kind, EntryKind::Directory);
        assert_eq!(entry.file_count, 3);
        assert_eq!(entry.size_bytes, size_bytes);
        assert_eq!(entry.deleted_ms, deleted_ms);
    }
    let same: Vec<_> = expected
        .iter()
        .filter(|entry| entry.path == "trash/same")
        .collect();
    assert_eq!(same.len(), 2);
    assert!(
        same.iter()
            .any(|entry| entry.kind == EntryKind::File && entry.size_bytes == 4)
    );
    assert!(
        same.iter()
            .any(|entry| entry.kind == EntryKind::Directory && entry.size_bytes == 5)
    );
    for scope in [
        "",
        "/trash",
        "trash",
        "trash/group-00",
        "trash/same",
        "absent",
    ] {
        for limit in [1, 7, MAX_PAGE_ENTRIES] {
            let actual = collect(limit, |after| {
                let page = vault.list_trash_page(scope, limit, after)?;
                Ok((page.entries, page.continuation))
            })?;
            let identities: BTreeSet<_> = actual
                .iter()
                .map(|entry| (&entry.path, entry.kind))
                .collect();
            assert_eq!(identities.len(), actual.len());
            assert_eq!(actual, vault.list_trash(scope)?);
        }
    }
    let cursor: TrashContinuation = round_trip(
        &vault
            .list_trash_page("trash", 1, None)?
            .continuation
            .ok_or("expected trash cursor")?,
    )?;
    let other = Vault::create(root.path().join("other"), "password")?;
    assert!(vault.list_trash_page("trash2", 1, Some(&cursor)).is_err());
    assert!(other.list_trash_page("trash", 1, Some(&cursor)).is_err());
    let forged = foreign_binding(&cursor, &other)?;
    assert!(vault.list_trash_page("trash", 1, Some(&forged)).is_err());
    let changed_scope = replace_field(&cursor, "prefix", Value::String("trash2".into()))?;
    assert!(
        vault
            .list_trash_page("trash", 1, Some(&changed_scope))
            .is_err()
    );
    reject_malformed_field(&cursor, "after_kind")?;
    for limit in [0, MAX_PAGE_ENTRIES + 1, usize::MAX] {
        assert!(matches!(
            vault.list_trash_page("trash", limit, None),
            Err(Error::InvalidConfig(_))
        ));
    }
    assert_eq!(vault.local_frontier()?, frontier);
    Ok(())
}

fn conflict_identity(conflict: &ConflictInfo) -> (String, Vec<FileId>) {
    let files: BTreeSet<_> = conflict.heads.iter().map(|head| head.file).collect();
    (conflict.path.clone(), files.into_iter().collect())
}

fn sort_conflicts(conflicts: &mut [ConflictInfo]) {
    conflicts.sort_by_key(conflict_identity);
}

fn conflict_page_key(conflict: &ConflictInfo) -> TestResult<(String, Option<FileId>)> {
    let first = conflict
        .heads
        .first()
        .ok_or("a conflict must retain at least one head")?;
    let deleted_file = conflict
        .heads
        .iter()
        .all(|head| head.is_tombstone)
        .then_some(first.file);
    Ok((conflict.path.clone(), deleted_file))
}

#[test]
fn conflict_pages_keep_content_tombstones_and_multiple_deleted_file_ids_at_one_path() -> TestResult
{
    let root = tempfile::tempdir()?;
    let a = Vault::create(root.path().join("vault"), "password")?;
    let b = second_device(root.path(), &a)?;
    for index in 0..ITEMS {
        a.write_file(&format!("mixed/item-{index:02}"), b"base")?;
    }
    for index in 0..7 {
        a.write_file(&format!("reused/item-{index:02}"), b"first identity")?;
    }
    exchange(&a, &b)?;
    for index in 0..ITEMS {
        let path = format!("mixed/item-{index:02}");
        a.write_file(&path, b"retained edit")?;
        b.delete_file(&path)?;
    }
    exchange(&a, &b)?;
    let mut deleted_files = BTreeMap::new();
    for generation in 0..2 {
        if generation != 0 {
            for index in 0..7 {
                a.write_file(&format!("reused/item-{index:02}"), b"second identity")?;
            }
            exchange(&a, &b)?;
        }
        for index in 0..7 {
            let path = format!("reused/item-{index:02}");
            deleted_files
                .entry(path.clone())
                .or_insert_with(BTreeSet::new)
                .insert(a.head(&path)?.file);
            a.write_file(&path, b"left deleted edit")?;
            a.delete_file(&path)?;
            b.write_file(&path, b"right deleted edit")?;
            b.delete_file(&path)?;
        }
        exchange(&a, &b)?;
    }
    // Each reused path now has a live path-conflict group and two distinct
    // deleted Version groups. A one-row page must cross both equal-path keys.
    for index in 0..7 {
        let path = format!("reused/item-{index:02}");
        a.write_file(&path, b"new live left identity")?;
        b.write_file(&path, b"new live right identity")?;
    }
    a.write_file("shadowed", b"hidden file")?;
    b.write_file("shadowed/child", b"directory child")?;
    exchange(&a, &b)?;
    for vault in [&a, &b] {
        vault.flush_pending_records()?;
        let frontier = vault.local_frontier()?;
        let mixed = vault.conflicts("mixed")?;
        assert_eq!(mixed.len(), ITEMS);
        for conflict in mixed {
            assert_eq!(conflict.kind, ConflictKind::Version);
            assert_eq!(conflict.heads.len(), 2);
            assert_eq!(
                conflict
                    .heads
                    .iter()
                    .filter(|head| head.is_tombstone)
                    .count(),
                1
            );
            assert_eq!(vault.read_file(&conflict.path)?, b"retained edit");
        }
        assert!(vault.list_trash("mixed")?.is_empty());
        for (path, files) in &deleted_files {
            assert_eq!(files.len(), 2);
            let groups = vault.conflicts(path)?;
            assert_eq!(groups.len(), 3);
            assert_eq!(
                groups
                    .iter()
                    .filter(|group| group.kind == ConflictKind::Path)
                    .count(),
                1
            );
            let deleted: Vec<_> = groups
                .iter()
                .filter(|group| group.heads.iter().all(|head| head.is_tombstone))
                .collect();
            assert_eq!(deleted.len(), 2);
            let found: BTreeSet<_> = deleted
                .iter()
                .flat_map(|group| group.heads.iter().map(|head| head.file))
                .collect();
            assert_eq!(&found, files);
            assert!(
                deleted
                    .iter()
                    .all(|group| group.kind == ConflictKind::Version && group.heads.len() == 2)
            );
        }
        let shadowed = vault.conflicts("shadowed")?;
        assert_eq!(shadowed.len(), 1);
        assert_eq!(
            shadowed.first().ok_or("missing shadowed conflict")?.kind,
            ConflictKind::Path
        );
        for prefix in [
            "",
            "/",
            "mixed",
            "reused",
            "reused/item-00",
            "shadowed",
            "missing",
        ] {
            let mut expected = vault.conflicts(prefix)?;
            sort_conflicts(&mut expected);
            for limit in [1, 7, MAX_PAGE_ENTRIES] {
                let mut actual = collect(limit, |after| {
                    let page = vault.conflicts_page(prefix, limit, after)?;
                    Ok((page.entries, page.continuation))
                })?;
                let identities: BTreeSet<_> = actual.iter().map(conflict_identity).collect();
                assert_eq!(identities.len(), actual.len());
                let keys: Vec<_> = actual
                    .iter()
                    .map(conflict_page_key)
                    .collect::<TestResult<_>>()?;
                assert!(keys.windows(2).all(|pair| pair[0] < pair[1]));
                sort_conflicts(&mut actual);
                assert_eq!(actual, expected);
            }
        }
        assert_eq!(vault.local_frontier()?, frontier);
    }
    let cursor: ConflictContinuation = round_trip(
        &a.conflicts_page("reused", 1, None)?
            .continuation
            .ok_or("expected conflict cursor")?,
    )?;
    let other = Vault::create(root.path().join("other"), "password")?;
    assert!(a.conflicts_page("mixed", 1, Some(&cursor)).is_err());
    assert!(other.conflicts_page("reused", 1, Some(&cursor)).is_err());
    let forged = foreign_binding(&cursor, &other)?;
    assert!(a.conflicts_page("reused", 1, Some(&forged)).is_err());
    let changed_scope = replace_field(&cursor, "prefix", Value::String("mixed".into()))?;
    assert!(a.conflicts_page("reused", 1, Some(&changed_scope)).is_err());
    reject_malformed_field(&cursor, "after_deleted_file")?;
    for limit in [0, MAX_PAGE_ENTRIES + 1, usize::MAX] {
        assert!(matches!(
            a.conflicts_page("", limit, None),
            Err(Error::InvalidConfig(_))
        ));
    }
    Ok(())
}

fn retirement_values(entries: Vec<RetirementInfo>) -> TestResult<BTreeMap<String, Value>> {
    entries
        .into_iter()
        .map(|entry| Ok((entry.id.to_string(), serde_json::to_value(entry)?)))
        .collect()
}

#[test]
fn retirement_pages_preserve_all_targets_deadlines_and_pending_cancelled_effective_states()
-> TestResult {
    let root = tempfile::tempdir()?;
    let clock = clock();
    let vault = Vault::create_with_clock(root.path().join("vault"), "password", clock.clone())?;
    let mut targets = BTreeMap::new();
    for index in 0..ITEMS {
        let path = format!("history/item-{index:02}");
        let mut old = BTreeSet::new();
        for version in 0..4 {
            vault.write_file(&path, format!("{index:02}:version-{version}").as_bytes())?;
            if version != 3 {
                old.insert(vault.head(&path)?.version);
            }
        }
        acknowledge(&vault)?;
        let id = vault
            .purge_history(&path)?
            .ok_or("expected history retirement")?;
        targets.insert(id, old);
        if index % 3 == 0 {
            vault.cancel_retirement(&id)?;
        }
    }
    let before_effect = vault.retirements()?;
    assert!(
        before_effect
            .iter()
            .any(|entry| entry.state == RetirementState::Pending)
    );
    assert!(
        before_effect
            .iter()
            .any(|entry| entry.state == RetirementState::Cancelled)
    );
    // Grace starts at the first anchor that confirms a proposal and its
    // successor selects. Without synchronized anchors local time alone
    // leaves every proposal pending.
    #[cfg(feature = "sync")]
    retirement_anchors::admit_confirming_and_selecting_anchors(
        root.path(),
        &[&vault],
        &|| clock.now_ms(),
        &|time| clock.set(time),
        30 * DAY_MS,
    )?;
    #[cfg(not(feature = "sync"))]
    {
        clock.set(BASE_EPOCH_MS + 31 * DAY_MS);
        vault.rebuild_content_references()?;
    }
    for index in 0..3 {
        let path = format!("late/item-{index}");
        vault.write_file(&path, b"late old")?;
        let old = vault.head(&path)?.version;
        vault.write_file(&path, b"late new")?;
        acknowledge(&vault)?;
        let id = vault
            .purge_history(&path)?
            .ok_or("expected late retirement")?;
        targets.insert(id, BTreeSet::from([old]));
    }
    vault.flush_pending_records()?;
    let frontier = vault.local_frontier()?;
    let expected = vault.retirements()?;
    assert_eq!(expected.len(), ITEMS + 3);
    let mut states = vec![RetirementState::Pending, RetirementState::Cancelled];
    if cfg!(feature = "sync") {
        states.push(RetirementState::Effective);
    }
    for state in states {
        assert!(expected.iter().any(|entry| entry.state == state));
    }
    for entry in &expected {
        assert_eq!(
            &entry.targets.iter().copied().collect::<BTreeSet<_>>(),
            targets.get(&entry.id).ok_or("unknown retirement")?
        );
        assert_eq!(entry.origin_device, vault.device_id()?);
        if entry.pending_since_epoch_ms == u64::MAX {
            // No anchor confirms it yet: every deadline is still open, and
            // only a selection could make it effective.
            assert_ne!(entry.state, RetirementState::Effective);
            assert_eq!(entry.effect_epoch_ms, u64::MAX);
            assert_eq!(entry.local_drop_epoch_ms, u64::MAX);
            assert_eq!(entry.store_gc_epoch_ms, u64::MAX);
            continue;
        }
        assert_eq!(
            entry.effect_epoch_ms,
            entry.pending_since_epoch_ms + 30 * DAY_MS
        );
        assert!(entry.local_drop_epoch_ms >= entry.effect_epoch_ms + DAY_MS);
        assert!(entry.store_gc_epoch_ms > entry.local_drop_epoch_ms);
    }
    let expected = retirement_values(expected)?;
    for limit in [1, 7, MAX_PAGE_ENTRIES] {
        let actual = collect(limit, |after| {
            let page = vault.retirements_page(limit, after)?;
            Ok((page.entries, page.continuation))
        })?;
        let identities: BTreeSet<_> = actual.iter().map(|entry| entry.id).collect();
        assert_eq!(identities.len(), actual.len());
        assert!(actual.windows(2).all(|pair| pair[0].id < pair[1].id));
        // Full public projection includes rejected_targets, reason and every
        // deadline; comparing only the proposal IDs would lose those fields.
        assert_eq!(retirement_values(actual)?, expected);
    }
    let cursor: RetirementContinuation = round_trip(
        &vault
            .retirements_page(1, None)?
            .continuation
            .ok_or("expected retirement cursor")?,
    )?;
    let other = Vault::create(root.path().join("other"), "password")?;
    assert!(other.retirements_page(1, Some(&cursor)).is_err());
    let forged = foreign_binding(&cursor, &other)?;
    assert!(vault.retirements_page(1, Some(&forged)).is_err());
    reject_malformed_field(&cursor, "after_id")?;
    for limit in [0, MAX_PAGE_ENTRIES + 1, usize::MAX] {
        assert!(matches!(
            vault.retirements_page(limit, None),
            Err(Error::InvalidConfig(_))
        ));
    }
    assert_eq!(vault.local_frontier()?, frontier);
    Ok(())
}

#[test]
fn only_local_pages_preserve_holder_retirement_cache_and_empty_body_filters() -> TestResult {
    let root = tempfile::tempdir()?;
    let clock = clock();
    let a = Vault::create_with_clock(root.path().join("vault"), "password", clock.clone())?;
    let b = second_device(root.path(), &a)?;
    b.set_clock(clock.clone())?;
    let mut shared = Vec::new();
    for index in 0..ITEMS {
        let path = format!("shared/item-{index:02}");
        a.write_file(&path, format!("shared-body-{index}").as_bytes())?;
        shared.push(a.head(&path)?.version);
    }
    while a.flush_remote_pack(true)?.is_some() {}
    exchange(&a, &b)?;
    b.fetch_missing_content()?;
    b.flush_remote_pack(true)?;
    assert!(b.publish_sync_position()?);
    exchange(&a, &b)?;
    let peer = b.device_id()?;
    for version in &shared {
        assert!(
            a.version_availability(version)?
                .contains(&cipherfs::core::Holder::Device(peer))
        );
    }
    assert!(a.only_local_versions()?.is_empty());

    let mut exclusive = BTreeSet::new();
    for index in 0..ITEMS {
        let path = format!("exclusive/item-{index:02}");
        a.write_file(&path, format!("exclusive-body-{index}").as_bytes())?;
        exclusive.insert(a.head(&path)?.version);
    }
    a.write_file("retired/file", b"retired distinct old content")?;
    let retired = a.head("retired/file")?.version;
    a.write_file("retired/file", b"retained distinct current content")?;
    exclusive.insert(a.head("retired/file")?.version);
    acknowledge(&a)?;
    a.purge_version(&retired)?
        .ok_or("expected old version retirement")?;
    a.write_file("empty", b"")?;
    let empty = a.head("empty")?.version;
    a.write_file("empty-deleted", b"")?;
    a.delete_file("empty-deleted")?;
    let tombstone = a
        .file_history("empty-deleted")?
        .into_iter()
        .find(|version| version.is_current && version.is_tombstone)
        .ok_or("expected current tombstone")?
        .version;
    // The peer writes after its last published content position. Importing
    // only metadata leaves neither a reported holder nor a local cached body.
    let mut missing = Vec::new();
    for index in 0..ITEMS {
        let path = format!("missing/item-{index:02}");
        b.write_file(&path, format!("unfetched-peer-body-{index}").as_bytes())?;
        let version = b.head(&path)?.version;
        missing.push((path, version));
    }
    exchange(&a, &b)?;
    clock.set(BASE_EPOCH_MS + 31 * DAY_MS);
    a.rebuild_content_references()?;
    assert!(matches!(
        a.version_info(&retired),
        Err(Error::VersionNotFound(_))
    ));
    for (path, version) in &missing {
        assert!(!a.is_content_cached(path)?);
        assert!(a.version_availability(version)?.is_empty());
    }
    for version in &exclusive {
        assert_eq!(
            a.version_availability(version)?,
            vec![cipherfs::core::Holder::Device(a.device_id()?)]
        );
    }

    a.flush_pending_records()?;

    let frontier = a.local_frontier()?;
    let mut expected = a.only_local_versions()?;
    expected.sort();
    assert_eq!(expected.iter().copied().collect::<BTreeSet<_>>(), exclusive);
    assert!(!expected.contains(&retired));
    assert!(!expected.contains(&empty));
    assert!(!expected.contains(&tombstone));
    assert!(shared.iter().all(|version| !expected.contains(version)));
    assert!(
        missing
            .iter()
            .all(|(_, version)| !expected.contains(version))
    );
    for limit in [1, 7, MAX_PAGE_ENTRIES] {
        let actual = collect(limit, |after| {
            let page = a.only_local_versions_page(limit, after)?;
            assert_eq!(page.total_count, expected.len() as u64);
            Ok((page.entries, page.continuation))
        })?;
        let identities: BTreeSet<_> = actual.iter().copied().collect();
        assert_eq!(identities.len(), actual.len());
        assert_eq!(actual, expected);
    }
    let cursor: OnlyLocalContinuation = round_trip(
        &a.only_local_versions_page(1, None)?
            .continuation
            .ok_or("expected local-content cursor")?,
    )?;
    let other = Vault::create(root.path().join("other"), "password")?;
    assert!(other.only_local_versions_page(1, Some(&cursor)).is_err());
    let forged = foreign_binding(&cursor, &other)?;
    assert!(a.only_local_versions_page(1, Some(&forged)).is_err());
    reject_malformed_field(&cursor, "after_version")?;
    for limit in [0, MAX_PAGE_ENTRIES + 1, usize::MAX] {
        assert!(matches!(
            a.only_local_versions_page(limit, None),
            Err(Error::InvalidConfig(_))
        ));
    }
    let empty_page = other.only_local_versions_page(1, None)?;
    assert!(empty_page.entries.is_empty());
    assert!(empty_page.continuation.is_none());
    assert_eq!(empty_page.total_count, 0);
    assert_eq!(a.local_frontier()?, frontier);
    Ok(())
}
