//! Shared conflict heads and resolutions across independently writing devices.
#![allow(clippy::unwrap_used)]

mod common;
use cipherfs::core::{Clock, ConflictKind, FileId, Vault, VersionId};
use common::{device, exchange, second_device};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

struct TestClock(AtomicU64);

impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn assert_move_chain(vault: &Vault, file: FileId, versions: &[VersionId; 4]) {
    let files = vault.list("").unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].path, "final");
    assert!(!vault.exists("a").unwrap());
    assert!(!vault.exists("middle").unwrap());
    assert_eq!(vault.read_file("final").unwrap(), b"edited");
    let head = vault.head("final").unwrap();
    assert_eq!(head.file, file);
    assert_eq!(head.version, versions[3]);
    assert_eq!(head.heads.len(), 2);
    for (version, path, content) in [
        (versions[2], "final", b"base".as_slice()),
        (versions[3], "middle", b"edited".as_slice()),
    ] {
        let info = head
            .heads
            .iter()
            .find(|head| head.version == version)
            .unwrap();
        assert_eq!(info.file, file);
        assert_eq!(vault.version_info(&version).unwrap().path, path);
        assert_eq!(read_head(vault, "final", &version), content);
    }
    let conflicts = vault.conflicts("").unwrap();
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].path, "final");
    assert_eq!(conflicts[0].kind, ConflictKind::Version);
    assert_eq!(conflicts[0].heads.len(), 2);
    let history = vault.file_history("final").unwrap();
    assert_eq!(history.len(), 4);
    for (index, version) in versions.iter().enumerate() {
        let info = history
            .iter()
            .find(|info| info.version == *version)
            .unwrap();
        assert_eq!(info.file, file);
        assert_eq!(info.is_head, index >= 2);
        let parents = match index {
            0 => vec![],
            1 => vec![versions[0]],
            _ => vec![versions[1]],
        };
        assert_eq!(info.parents, parents);
    }
}

fn move_chain_with_clocks(move_time_ms: u64, edit_time_ms: u64, enroll_after_existing_file: bool) {
    for reverse_import in [false, true] {
        let root = tempfile::tempdir().unwrap();
        // Same-device publication times are monotonic. The old high clock
        // belongs to a different device from the low-clock move chain.
        let creator = Vault::create_with_clock(
            root.path().join("creator"),
            "password",
            Arc::new(TestClock(AtomicU64::new(5000))),
        )
        .unwrap();
        if enroll_after_existing_file {
            creator.write_file("a", b"base").unwrap();
        }
        let mover = second_device(root.path(), "mover", &creator);
        let editor = second_device(root.path(), "editor", &creator);
        if !enroll_after_existing_file {
            creator.write_file("a", b"base").unwrap();
        }
        let initial = creator.head("a").unwrap();
        let move_clock = Arc::new(TestClock(AtomicU64::new(1000)));
        mover.set_clock(move_clock.clone()).unwrap();
        editor
            .set_clock(Arc::new(TestClock(AtomicU64::new(edit_time_ms))))
            .unwrap();
        exchange(&creator, &mover);
        if !enroll_after_existing_file {
            exchange(&creator, &editor);
        }
        // In the existing-file enrollment case the editor learns the file
        // from the mover, exercising late high-clock ancestor replay.
        mover.move_file("a", "middle").unwrap();
        let middle = mover.head("middle").unwrap().version;
        exchange(&mover, &editor);
        move_clock.0.store(move_time_ms, Ordering::SeqCst);
        mover.move_file("middle", "final").unwrap();
        let moved = mover.head("final").unwrap().version;
        editor.write_file("middle", b"edited").unwrap();
        let edited = editor.head("middle").unwrap().version;
        let versions = [initial.version, middle, moved, edited];
        assert_eq!(mover.version_info(&initial.version).unwrap().time_ms, 5000);
        assert_eq!(mover.version_info(&middle).unwrap().time_ms, 1000);
        assert_eq!(mover.version_info(&moved).unwrap().time_ms, move_time_ms);
        assert_eq!(editor.version_info(&edited).unwrap().time_ms, edit_time_ms);
        if reverse_import {
            exchange(&editor, &mover);
        } else {
            exchange(&mover, &editor);
        }
        assert_eq!(mover.conflicts("").unwrap(), editor.conflicts("").unwrap());
        for vault in [&mover, &editor] {
            assert_move_chain(vault, initial.file, &versions);
        }
        mover.close().unwrap();
        editor.close().unwrap();
        let mover = Vault::open(root.path().join("mover"), "password").unwrap();
        let editor = Vault::open(root.path().join("editor"), "password").unwrap();
        for vault in [&mover, &editor] {
            assert_move_chain(vault, initial.file, &versions);
        }
        mover.write_file("final", b"resolved at final").unwrap();
        exchange(&mover, &editor);
        for vault in [&mover, &editor] {
            assert!(!vault.exists("a").unwrap());
            assert!(!vault.exists("middle").unwrap());
            assert_eq!(vault.read_file("final").unwrap(), b"resolved at final");
            assert_eq!(vault.head("final").unwrap().file, initial.file);
            assert!(vault.conflicts("").unwrap().is_empty());
            let resolved = vault
                .version_info(&vault.head("final").unwrap().version)
                .unwrap();
            assert_eq!(resolved.parents.len(), 2);
            assert!(resolved.parents.contains(&moved));
            assert!(resolved.parents.contains(&edited));
            assert_eq!(vault.file_history("final").unwrap().len(), 5);
        }
    }
}

#[test]
fn move_chain_and_newer_concurrent_edit_use_the_causal_base_despite_clock_skew() {
    move_chain_with_clocks(2000, 3000, false);
}

#[test]
fn move_chain_and_older_concurrent_edit_use_the_causal_base_despite_clock_skew() {
    move_chain_with_clocks(3000, 2000, false);
}

#[test]
fn move_chain_and_equal_time_concurrent_edit_use_the_causal_base_despite_clock_skew() {
    move_chain_with_clocks(2000, 2000, false);
}

#[test]
fn move_chain_and_edit_prune_ancestor_heads_when_enrollment_follows_the_file() {
    move_chain_with_clocks(2000, 3000, true);
}

fn read_head(vault: &Vault, path: &str, version: &VersionId) -> Vec<u8> {
    let mut bytes = Vec::new();
    vault
        .read_head_to_writer(path, version, &mut bytes)
        .unwrap();
    bytes
}

#[test]
fn keep_and_rename_selected_head_is_one_identity_preserving_resolution() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    a.write_file("same", b"base").unwrap();
    exchange(&a, &b);
    a.write_file("same", b"a edit").unwrap();
    b.write_file("same", b"b edit").unwrap();
    exchange(&a, &b);
    let current = a.head("same").unwrap();
    let selected = current
        .heads
        .iter()
        .find(|head| head.version != current.version)
        .unwrap();
    let expected = read_head(&a, "same", &selected.version);
    let previous_seq = a
        .local_frontier()
        .unwrap()
        .into_iter()
        .find(|reference| reference.device == a.device_id().unwrap())
        .unwrap()
        .seq;
    let resolved = a
        .keep_and_rename_head("same", &selected.version, "saved")
        .unwrap();
    a.flush_pending_records().unwrap();
    let info = a.version_info(&resolved).unwrap();
    assert_eq!(info.file, selected.file);
    let mut parents = current
        .heads
        .iter()
        .map(|head| head.version)
        .collect::<Vec<_>>();
    parents.sort();
    assert_eq!(info.parents, parents);
    assert_eq!(
        a.local_frontier()
            .unwrap()
            .into_iter()
            .find(|reference| reference.device == a.device_id().unwrap())
            .unwrap()
            .seq,
        previous_seq + 1
    );
    exchange(&a, &b);
    for vault in [&a, &b] {
        assert!(!vault.exists("same").unwrap());
        assert_eq!(vault.read_file("saved").unwrap(), expected);
        assert_eq!(vault.head("saved").unwrap().version, resolved);
        assert_eq!(vault.file_history("saved").unwrap().len(), 4);
    }
    a.close().unwrap();
    let reopened = Vault::open(root.path().join("a"), "password").unwrap();
    assert_eq!(reopened.read_file("saved").unwrap(), expected);
    assert_eq!(reopened.head("saved").unwrap().file, selected.file);
}

#[test]
fn keep_and_rename_preserves_key_shadows_and_other_contenders() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    a.write_file("same", b"a body").unwrap();
    b.write_file("same", b"b body").unwrap();
    a.write_file("a", b"ancestor file").unwrap();
    exchange(&a, &b);
    let presented = a.head("same").unwrap();
    let selected = presented
        .heads
        .iter()
        .find(|head| head.file != presented.file)
        .unwrap();
    let expected = read_head(&a, "same", &selected.version);
    a.keep_and_rename_head("same", &selected.version, "a/b")
        .unwrap();
    assert_eq!(a.read_file("a").unwrap(), b"ancestor file");
    assert_eq!(a.read_file("a/b").unwrap(), expected);
    assert_eq!(a.head("a/b").unwrap().file, selected.file);
    assert_eq!(a.head("same").unwrap().file, presented.file);
    assert!(
        a.conflicts("")
            .unwrap()
            .iter()
            .any(|conflict| conflict.path == "a")
    );
    a.write_file("shadow", b"hidden").unwrap();
    let hidden = a.head("shadow").unwrap();
    a.write_file("shadow/child", b"child").unwrap();
    a.keep_and_rename_head("shadow", &hidden.version, "rescued")
        .unwrap();
    exchange(&a, &b);
    for vault in [&a, &b] {
        assert_eq!(vault.read_file("shadow/child").unwrap(), b"child");
        assert_eq!(vault.read_file("rescued").unwrap(), b"hidden");
        assert_eq!(vault.head("rescued").unwrap().file, hidden.file);
        assert_eq!(vault.read_file("a/b").unwrap(), expected);
    }
}

#[test]
fn keep_and_rename_rejects_invalid_stale_unrelated_and_deleted_heads_atomically() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    a.write_file("file", b"old").unwrap();
    let old = a.head("file").unwrap().version;
    a.write_file("file", b"new").unwrap();
    let current = a.head("file").unwrap().version;
    a.write_file("occupied", b"occupied").unwrap();
    a.write_file("dir/child", b"child").unwrap();
    let frontier = a.local_frontier().unwrap();
    for (path, head, destination) in [
        ("file", current, "occupied"),
        ("file", current, "dir"),
        ("file", current, "file"),
        ("file", current, "../invalid"),
        ("file", old, "saved"),
        ("other", current, "saved"),
        ("file", VersionId([0; 32]), "saved"),
    ] {
        assert!(a.keep_and_rename_head(path, &head, destination).is_err());
        assert_eq!(a.local_frontier().unwrap(), frontier);
        assert_eq!(a.read_file("file").unwrap(), b"new");
    }
    a.delete_file("file").unwrap();
    let deletion = a.file_history("file").unwrap()[0].version;
    let frontier = a.local_frontier().unwrap();
    assert!(a.keep_and_rename_head("file", &deletion, "saved").is_err());
    assert_eq!(a.local_frontier().unwrap(), frontier);
}

#[test]
fn concurrent_content_edits_survive_attribute_merge_with_origins_and_times() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    a.write_file("notes/report", b"base").unwrap();
    exchange(&a, &b);
    a.write_file("notes/report", b"edit a").unwrap();
    let a_head = a.head("notes/report").unwrap().version;
    b.write_file("notes/report", b"edit b").unwrap();
    let b_head = b.head("notes/report").unwrap().version;
    exchange(&a, &b);
    assert_eq!(a.conflicts("").unwrap(), b.conflicts("").unwrap());
    for vault in [&a, &b] {
        let conflicts = vault.conflicts("notes").unwrap();
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].kind, ConflictKind::Version);
        assert_eq!(conflicts[0].heads.len(), 2);
        for (version, origin, content) in [
            (a_head, a.device_id().unwrap(), b"edit a"),
            (b_head, b.device_id().unwrap(), b"edit b"),
        ] {
            let head = conflicts[0]
                .heads
                .iter()
                .find(|head| head.version == version)
                .unwrap();
            assert_eq!(head.origin_device, origin);
            assert!(head.origin_name.is_some());
            assert!(head.time_ms > 0);
            assert_eq!(read_head(vault, "notes/report", &version), content);
        }
        assert_eq!(vault.head("notes/report").unwrap().conflict_count(), 1);
        assert_eq!(vault.list("notes").unwrap()[0].conflict_count, 1);
        assert!(vault.conflicts("note").unwrap().is_empty());
    }
    a.write_file("notes/report", b"merged").unwrap();
    exchange(&a, &b);
    for vault in [&a, &b] {
        assert!(vault.conflicts("").unwrap().is_empty());
        assert_eq!(vault.read_file("notes/report").unwrap(), b"merged");
        let history = vault.file_history("notes/report").unwrap();
        assert!(history[0].parents.contains(&a_head));
        assert!(history[0].parents.contains(&b_head));
        assert!(history.iter().filter(|version| !version.is_head).count() >= 3);
    }
}

#[test]
fn explicit_resolution_can_keep_the_losing_content_and_open_reads_stay_pinned() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    a.write_file("file", b"base").unwrap();
    exchange(&a, &b);
    a.write_file("file", b"a").unwrap();
    b.write_file("file", b"b").unwrap();
    exchange(&a, &b);
    let heads = a.head("file").unwrap().heads;
    let keep = heads[1].version;
    let expected = read_head(&a, "file", &keep);
    let pinned = a.open_head_handle("file", &heads[0].version).unwrap();
    assert!(pinned.write_range(0, b"no").is_err());
    assert!(pinned.truncate(0).is_err());
    let resolved = a.resolve_conflict("file", &keep).unwrap();
    exchange(&a, &b);
    for vault in [&a, &b] {
        assert!(vault.conflicts("").unwrap().is_empty());
        assert_eq!(vault.read_file("file").unwrap(), expected);
        assert_eq!(vault.head("file").unwrap().version, resolved);
        assert!(
            vault
                .read_head_to_writer("file", &keep, std::io::sink())
                .is_err()
        );
        let mut historical = Vec::new();
        vault
            .read_version_to_writer(&keep, &mut historical)
            .unwrap();
        assert_eq!(historical, expected);
    }
    let mut bytes = Vec::new();
    pinned.read_to_writer(&mut bytes).unwrap();
    assert_eq!(bytes.len(), 1);
}

#[test]
fn concurrent_edit_and_delete_keep_content_until_a_head_is_chosen() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    a.write_file("file", b"base").unwrap();
    exchange(&a, &b);
    a.write_file("file", b"edited").unwrap();
    b.delete_file("file").unwrap();
    exchange(&a, &b);
    for vault in [&a, &b] {
        assert_eq!(vault.read_file("file").unwrap(), b"edited");
        assert!(vault.list_trash("").unwrap().is_empty());
        let conflict = vault.conflicts("").unwrap().remove(0);
        assert_eq!(conflict.heads.len(), 2);
        assert_eq!(
            conflict
                .heads
                .iter()
                .filter(|head| head.is_tombstone)
                .count(),
            1
        );
    }
    let deletion = a
        .head("file")
        .unwrap()
        .heads
        .into_iter()
        .find(|head| head.is_tombstone)
        .unwrap()
        .version;
    a.resolve_conflict("file", &deletion).unwrap();
    exchange(&a, &b);
    for vault in [&a, &b] {
        assert!(!vault.exists("file").unwrap());
        assert!(vault.conflicts("").unwrap().is_empty());
        assert_eq!(vault.list_trash("").unwrap().len(), 1);
    }
}

#[test]
fn same_name_creations_are_readable_and_the_loser_can_be_moved_by_identity() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    exchange(&a, &b);
    a.write_file("same", b"from a").unwrap();
    b.write_file("same", b"from b").unwrap();
    exchange(&a, &b);
    assert_eq!(a.conflicts("").unwrap(), b.conflicts("").unwrap());
    let conflict = a.conflicts("").unwrap().remove(0);
    assert_eq!(conflict.kind, ConflictKind::Path);
    assert_ne!(conflict.heads[0].file, conflict.heads[1].file);
    let loser = &conflict.heads[1];
    let expected = read_head(&a, "same", &loser.version);
    a.move_file_id(&loser.file, "renamed").unwrap();
    exchange(&a, &b);
    for vault in [&a, &b] {
        assert!(vault.conflicts("").unwrap().is_empty());
        assert_eq!(vault.read_file("renamed").unwrap(), expected);
        assert_eq!(vault.head("renamed").unwrap().file, loser.file);
        assert_eq!(vault.head("same").unwrap().file, conflict.heads[0].file);
        assert!(vault.list_trash("").unwrap().is_empty());
    }
}

#[test]
fn path_resolution_and_writes_supersede_all_contenders_and_retain_their_history() {
    for operation in ["resolve", "write", "range", "handle"] {
        let root = tempfile::tempdir().unwrap();
        let a = device(root.path(), "a");
        let b = second_device(root.path(), "b", &a);
        exchange(&a, &b);
        a.write_file("same", b"a").unwrap();
        b.write_file("same", b"b").unwrap();
        exchange(&a, &b);
        let conflict = a.conflicts("").unwrap().remove(0);
        let keep = conflict.heads[1].version;
        match operation {
            "resolve" => {
                a.resolve_conflict("same", &keep).unwrap();
            }
            "write" => a.write_file("same", b"resolved").unwrap(),
            "range" => a.write_range("same", 0, b"resolved").unwrap(),
            "handle" => a
                .open_file_handle("same")
                .unwrap()
                .write_range(0, b"resolved")
                .unwrap(),
            _ => unreachable!(),
        }
        exchange(&a, &b);
        for vault in [&a, &b] {
            assert!(vault.conflicts("").unwrap().is_empty(), "{operation}");
            let history = vault.file_history("same").unwrap();
            for head in &conflict.heads {
                let previous = history
                    .iter()
                    .find(|version| version.version == head.version)
                    .unwrap();
                assert_eq!(previous.file, head.file);
                assert!(!previous.is_head);
            }
        }
    }
}

#[test]
fn every_contenders_heads_are_visible_and_invalid_keep_is_rejected_atomically() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    a.write_file("same", b"a base").unwrap();
    let c = second_device(root.path(), "c", &a);
    exchange(&a, &c);
    a.write_file("same", b"a edit").unwrap();
    c.write_file("same", b"c edit").unwrap();
    b.write_file("same", b"b file").unwrap();
    exchange(&a, &c);
    exchange(&a, &b);
    let heads = a.head("same").unwrap().heads;
    assert_eq!(heads.len(), 3);
    assert_eq!(a.list("").unwrap()[0].conflict_count, 2);
    let before = a.local_frontier().unwrap();
    assert!(a.resolve_conflict("same", &VersionId([0; 32])).is_err());
    assert_eq!(before, a.local_frontier().unwrap());
    a.resolve_conflict("same", &heads[0].version).unwrap();
    exchange(&a, &b);
    exchange(&a, &c);
    assert!(c.conflicts("").unwrap().is_empty());
}

#[test]
fn a_shadowed_file_counts_on_the_directory_and_can_be_recovered_by_identity() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    a.write_file("a", b"shadowed").unwrap();
    a.write_file("a/b", b"child").unwrap();
    assert_eq!(a.head("a").unwrap().conflict_count(), 1);
    assert_eq!(a.get_entry_info("a").unwrap().conflict_count, 1);
    assert!(
        a.list("")
            .unwrap()
            .iter()
            .all(|entry| entry.conflict_count == 1)
    );
    let conflict = a.conflicts("").unwrap().remove(0);
    assert_eq!(conflict.kind, ConflictKind::Path);
    assert_eq!(conflict.heads.len(), 1);
    assert_eq!(read_head(&a, "a", &conflict.heads[0].version), b"shadowed");
    a.move_file_id(&conflict.heads[0].file, "visible").unwrap();
    assert!(a.conflicts("").unwrap().is_empty());
    assert_eq!(a.read_file("visible").unwrap(), b"shadowed");
    assert_eq!(a.read_file("a/b").unwrap(), b"child");
}

#[test]
fn deleted_branch_conflicts_are_visible_and_resolution_preserves_a_recreated_file() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    a.write_file("trash/item", b"base").unwrap();
    exchange(&a, &b);
    let deleted_file = a.head("trash/item").unwrap().file;
    // Distinct branches have different tombstone identities; identical deletes
    // of the exact same parents deduplicate as the same content-addressed record.
    a.write_file("trash/item", b"a edit").unwrap();
    a.delete_file("trash/item").unwrap();
    b.write_file("trash/item", b"b edit").unwrap();
    b.delete_file("trash/item").unwrap();
    exchange(&a, &b);
    assert_eq!(a.conflicts("").unwrap(), b.conflicts("").unwrap());
    let conflict = a.conflicts("trash").unwrap().remove(0);
    assert_eq!(conflict.kind, ConflictKind::Version);
    assert_eq!(conflict.heads.len(), 2);
    assert!(
        conflict
            .heads
            .iter()
            .all(|head| head.file == deleted_file && head.is_tombstone)
    );
    a.write_file("trash/item", b"recreated").unwrap();
    let recreated = a.head("trash/item").unwrap();
    assert_ne!(recreated.file, deleted_file);
    assert_eq!(recreated.conflict_count(), 0);
    assert_eq!(a.conflicts("trash/item").unwrap(), vec![conflict.clone()]);
    let resolved = a
        .resolve_conflict("trash/item", &conflict.heads[1].version)
        .unwrap();
    exchange(&a, &b);
    for vault in [&a, &b] {
        assert!(vault.conflicts("").unwrap().is_empty());
        assert_eq!(vault.head("trash/item").unwrap().version, recreated.version);
        assert_eq!(vault.read_file("trash/item").unwrap(), b"recreated");
        let deletion = vault.version_info(&resolved).unwrap();
        assert_eq!(deletion.file, deleted_file);
        assert!(deletion.is_tombstone);
        assert_eq!(deletion.parents.len(), 2);
        assert_eq!(vault.list_trash("trash").unwrap().len(), 1);
    }
}

#[test]
fn keeping_a_deletion_in_a_path_conflict_preserves_open_handles_file_identity() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    let c = second_device(root.path(), "c", &a);
    a.write_file("same", b"base").unwrap();
    exchange(&a, &b);
    a.write_file("same", b"own edited body").unwrap();
    let own = a.head("same").unwrap().file;
    let handle = a.open_file_handle("same").unwrap();
    b.delete_file("same").unwrap();
    // c has not seen this file; it creates another identity at the same path.
    c.write_file("same", b"other file body").unwrap();
    exchange(&a, &b);
    exchange(&a, &c);
    let heads = a.head("same").unwrap().heads;
    let foreign = heads
        .iter()
        .find(|head| head.file != own && !head.is_tombstone)
        .unwrap();
    let deletion = heads
        .iter()
        .find(|head| head.file == own && head.is_tombstone)
        .unwrap();
    a.resolve_conflict("same", &deletion.version).unwrap();
    assert!(!handle.is_linked().unwrap());
    let mut retained = Vec::new();
    handle.read_to_writer(&mut retained).unwrap();
    assert_eq!(retained, b"own edited body");
    // Move the other identity out of the trash path before restoring this one.
    a.restore_version(&foreign.version).unwrap();
    a.move_file_id(&foreign.file, "other").unwrap();
    assert_eq!(a.restore_trash_prefix("same").unwrap().restored, 1);
    assert_eq!(a.head("same").unwrap().file, own);
    assert_eq!(a.read_file("same").unwrap(), b"own edited body");
    assert_eq!(a.read_file("other").unwrap(), b"other file body");
    assert!(
        a.file_history("same")
            .unwrap()
            .iter()
            .any(|version| version.version == foreign.version && version.file == foreign.file)
    );
}
