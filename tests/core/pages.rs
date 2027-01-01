//! Value continuations and bounded pages preserve the existing list/history views.
#![allow(clippy::unwrap_used)]

mod common;
use cipherfs::core::{Clock, EntryInfo, Error, MAX_PAGE_ENTRIES, Vault, VersionInfo};
use common::{device, exchange, second_device};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

fn listed(vault: &Vault, scope: &str, files: bool, limit: usize) -> Vec<EntryInfo> {
    let mut after = None;
    let mut entries = Vec::new();
    loop {
        let page = if files {
            vault.list_file_entries_page(scope, limit, after.as_ref())
        } else {
            vault.list_page(scope, limit, after.as_ref())
        }
        .unwrap();
        assert!(page.entries.len() <= limit);
        entries.extend(page.entries);
        after = page.continuation;
        if after.is_none() {
            return entries;
        }
    }
}

fn history(vault: &Vault, path: &str, limit: usize) -> Vec<VersionInfo> {
    let mut after = None;
    let mut entries = Vec::new();
    loop {
        let page = vault
            .file_history_page(path, limit, after.as_ref())
            .unwrap();
        assert!(page.entries.len() <= limit);
        entries.extend(page.entries);
        after = page.continuation;
        if after.is_none() {
            return entries;
        }
    }
}

#[test]
fn directory_pages_preserve_empty_derived_shadowed_and_contending_entries() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    a.create_directory("empty").unwrap();
    a.create_directory("empty/local").unwrap();
    a.write_file("same", b"a").unwrap();
    b.write_file("same", b"b").unwrap();
    b.write_file("same/child", b"derived").unwrap();
    a.write_file("docs/nested/a", b"a").unwrap();
    a.write_file("docs/z", b"z").unwrap();
    a.write_file("docs/._local", b"local only").unwrap();
    exchange(&a, &b);
    for vault in [&a, &b] {
        for path in ["", "/", "docs", "same", "empty", "empty/local", "missing"] {
            for limit in [1, 2, MAX_PAGE_ENTRIES] {
                assert_eq!(listed(vault, path, false, limit), vault.list(path).unwrap());
                assert_eq!(
                    listed(vault, path, true, limit),
                    vault.list_file_entries(path).unwrap()
                );
            }
        }
        let entries = vault.list("").unwrap();
        assert_eq!(
            entries.iter().filter(|entry| entry.path == "same").count(),
            2
        );
        assert!(
            entries
                .iter()
                .filter(|entry| entry.path == "same")
                .all(|entry| entry.conflict_count == 2)
        );
    }
}

#[test]
fn file_pages_use_literal_prefixes_instead_of_directory_semantics() {
    let root = tempfile::tempdir().unwrap();
    let vault = device(root.path(), "v");
    for path in [
        "doc",
        "docs/a",
        "docs/ab",
        "docs/deep/b",
        "docs2/a",
        "other",
    ] {
        vault.write_file(path, b"body").unwrap();
    }
    for prefix in [
        "", "doc", "/doc", "docs/", "docs/a", "docs//", "docs/../", "absent",
    ] {
        assert_eq!(
            listed(&vault, prefix, true, 1),
            vault.list_file_entries(prefix).unwrap()
        );
    }
    assert_eq!(listed(&vault, "docs", true, 2).len(), 4);
    assert_eq!(vault.list("docs").unwrap().len(), 3);
}

#[test]
fn limits_and_scopes_are_rejected_and_values_survive_serialization_and_reopen() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("v");
    let vault = Vault::create(&path, "password").unwrap();
    for key in ["a", "b", "c"] {
        vault.write_file(key, b"one").unwrap();
    }
    vault.write_file("a", b"two").unwrap();
    for limit in [0, MAX_PAGE_ENTRIES + 1, usize::MAX] {
        assert!(matches!(
            vault.list_page("", limit, None),
            Err(Error::InvalidConfig(_))
        ));
        assert!(matches!(
            vault.list_file_entries_page("", limit, None),
            Err(Error::InvalidConfig(_))
        ));
        assert!(matches!(
            vault.file_history_page("a", limit, None),
            Err(Error::InvalidConfig(_))
        ));
    }
    let first = vault.list_page("/", 1, None).unwrap();
    let after = first.continuation.unwrap();
    assert!(vault.list_page("other", 1, Some(&after)).is_err());
    assert!(vault.list_file_entries_page("", 1, Some(&after)).is_err());
    let other = device(root.path(), "other");
    assert!(other.list_page("", 1, Some(&after)).is_err());
    let first_history = vault.file_history_page("a", 1, None).unwrap();
    let history_after = first_history.continuation.unwrap();
    let encoded = serde_json::to_string(&history_after).unwrap();
    let json_after: cipherfs::core::HistoryContinuation = serde_json::from_str(&encoded).unwrap();
    assert_eq!(serde_json::to_string(&json_after).unwrap(), encoded);
    assert!(encoded.contains("b3-"));
    assert!(
        vault
            .file_history_page("b", 1, Some(&history_after))
            .is_err()
    );
    let encoded_entry = serde_json::to_string(&after).unwrap();
    let decoded_entry: cipherfs::core::EntryContinuation =
        serde_json::from_str(&encoded_entry).unwrap();
    assert_eq!(decoded_entry, after);
    assert_eq!(json_after, history_after);
    let after = decoded_entry;
    let history_after = json_after;
    vault.close().unwrap();
    let vault = Vault::open(&path, "password").unwrap();
    assert_eq!(
        vault.list_page("", 3, Some(&after)).unwrap().entries,
        vault.list("").unwrap()[1..]
    );
    assert_eq!(
        vault
            .file_history_page("/a", 3, Some(&history_after))
            .unwrap()
            .entries,
        vault.file_history("a").unwrap()[1..]
    );
}

#[test]
fn current_view_skips_insertions_before_the_boundary_and_observes_later_edits() {
    let root = tempfile::tempdir().unwrap();
    let vault = device(root.path(), "v");
    for path in ["b", "d", "f"] {
        vault.write_file(path, b"old").unwrap();
    }
    let after = vault.list_page("", 1, None).unwrap().continuation.unwrap();
    vault.write_file("a", b"before").unwrap();
    vault.write_file("c", b"after").unwrap();
    vault.delete_file("d").unwrap();
    let remaining = vault.list_page("", 10, Some(&after)).unwrap();
    assert_eq!(
        remaining
            .entries
            .iter()
            .map(|entry| entry.path.as_str())
            .collect::<Vec<_>>(),
        ["c", "f"]
    );
    assert!(remaining.continuation.is_none());
}

struct TestClock(AtomicU64);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[test]
fn history_pages_preserve_time_ties_cross_file_parents_and_deleted_views() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    // Above enrollment's real clock so both devices publish an equal time.
    let clock = Arc::new(TestClock(AtomicU64::new(4_000_000_000_000)));
    a.set_clock(clock.clone()).unwrap();
    b.set_clock(clock.clone()).unwrap();
    a.write_file("same", b"a").unwrap();
    b.write_file("same", b"b").unwrap();
    exchange(&a, &b);
    let contenders = a.conflicts("").unwrap().remove(0).heads;
    assert_eq!(contenders[0].time_ms, contenders[1].time_ms);
    a.resolve_conflict("same", &contenders[0].version).unwrap();
    exchange(&a, &b);
    for vault in [&a, &b] {
        let expected = vault.file_history("same").unwrap();
        assert!(
            expected
                .iter()
                .any(|entry| entry.file == contenders[0].file)
        );
        assert!(
            expected
                .iter()
                .any(|entry| entry.file == contenders[1].file)
        );
        for limit in [1, 2, 5] {
            assert_eq!(history(vault, "same", limit), expected);
        }
    }
    // Keep the cross-device publication tie above, but make deletion strictly
    // newer than every reachable version before asserting the history order.
    let deletion_time_ms = a
        .file_history("same")
        .unwrap()
        .iter()
        .map(|entry| entry.time_ms)
        .max()
        .unwrap()
        + 1;
    clock.0.store(deletion_time_ms, Ordering::SeqCst);
    a.delete_file("same").unwrap();
    assert!(history(&a, "same", 1)[0].is_tombstone);
    assert_eq!(history(&a, "same", 1), a.file_history("same").unwrap());
}

#[test]
fn history_traverses_live_ancestors_of_retired_versions_and_rejects_path_reuse() {
    use cipherfs::core::index::retirement::DAY_MS;
    let root = tempfile::tempdir().unwrap();
    let clock = Arc::new(TestClock(AtomicU64::new(DAY_MS)));
    let vault = Vault::create_with_clock(root.path().join("v"), "password", clock.clone()).unwrap();
    vault.write_file("a", b"base").unwrap();
    let base = vault.head("a").unwrap().version;
    vault.write_file("a", b"middle").unwrap();
    let middle = vault.head("a").unwrap().version;
    vault.write_file("a", b"current").unwrap();
    vault.flush_pending_records().unwrap();
    vault
        .mark_published(vault.local_frontier().unwrap()[0].seq)
        .unwrap();
    vault.purge_version(&middle).unwrap().unwrap();
    clock.0.store(32 * DAY_MS, Ordering::SeqCst);
    vault.rebuild_content_references().unwrap();
    let expected = vault.file_history("a").unwrap();
    assert_eq!(expected.len(), 2);
    assert!(expected.iter().any(|entry| entry.version == base));
    assert_eq!(history(&vault, "a", 1), expected);
    let after = vault
        .file_history_page("a", 1, None)
        .unwrap()
        .continuation
        .unwrap();
    vault.write_file("a", b"newer").unwrap();
    assert_eq!(
        vault
            .file_history_page("a", 2, Some(&after))
            .unwrap()
            .entries
            .len(),
        1
    );
    vault.move_file("a", "moved").unwrap();
    vault.write_file("a", b"replacement").unwrap();
    assert!(matches!(
        vault.file_history_page("a", 1, Some(&after)),
        Err(Error::InvalidConfig(_))
    ));
}

#[test]
fn literal_file_prefix_pages_can_start_after_an_absent_key() {
    let root = tempfile::tempdir().unwrap();
    let vault = device(root.path(), "v");
    for key in ["docs/a", "docs/c", "docs/deep/file", "other"] {
        vault.write_file(key, b"body").unwrap();
    }
    vault.create_directory("docs/b").unwrap();
    let page = vault
        .list_file_entries_page_after("/docs/", 1, "docs/b")
        .unwrap();
    assert_eq!(page.entries[0].path, "docs/c");
    let last = vault
        .list_file_entries_page("docs/", 1, page.continuation.as_ref())
        .unwrap();
    assert_eq!(last.entries[0].path, "docs/deep/file");
    assert!(last.continuation.is_none());
    assert!(vault.list_file_entries_page_after("docs/", 0, "").is_err());
    assert!(
        vault
            .list_file_entries_page_after("docs/", 1, "z")
            .unwrap()
            .entries
            .is_empty()
    );
}

#[test]
fn changes_between_directory_pages_neither_repeat_nor_lose_untouched_entries() {
    let root = tempfile::tempdir().unwrap();
    let vault = device(root.path(), "v");
    let names: Vec<String> = (0..30).map(|index| format!("n{index:02}")).collect();
    for name in &names {
        vault.write_file(name, b"old").unwrap();
    }
    let mut seen = Vec::new();
    let mut removed = Vec::new();
    let mut after = None;
    let mut round = 0;
    loop {
        let page = vault.list_page("", 7, after.as_ref()).unwrap();
        seen.extend(page.entries.into_iter().map(|entry| entry.path));
        after = page.continuation;
        if after.is_none() {
            break;
        }
        // Remove one name ahead of the cursor, add names on both sides of it.
        let boundary = seen.last().unwrap().clone();
        if let Some(ahead) = names
            .iter()
            .find(|name| **name > boundary && !removed.contains(*name))
        {
            vault.delete_file(ahead).unwrap();
            removed.push(ahead.clone());
        }
        vault
            .write_file(&format!("a{round:02}"), b"before")
            .unwrap();
        vault.write_file(&format!("z{round:02}"), b"after").unwrap();
        round += 1;
    }
    let mut unique = seen.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(
        unique.len(),
        seen.len(),
        "a name was listed twice: {seen:?}"
    );
    for name in names.iter().filter(|name| !removed.contains(*name)) {
        assert!(seen.contains(name), "{name} was lost: {seen:?}");
    }
    for name in &removed {
        assert!(
            !seen.contains(name),
            "{name} was removed before it was reached"
        );
    }
    assert!(seen.iter().all(|name| !name.starts_with('a')));
}
