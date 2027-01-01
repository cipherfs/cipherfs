//! Local-only entries: gitignore-matched files and directories that stay on
//! the device that created them.
#![allow(clippy::unwrap_used)]

mod common;
use cipherfs::core::{ContentType, EntryKind, Error, ExportOptions, Publish, Vault, VaultPolicy};
use common::{device, exchange, second_device};

fn flags(vault: &Vault, prefix: &str) -> Vec<(String, bool)> {
    vault
        .list_files_with_prefix(prefix)
        .unwrap()
        .into_iter()
        .map(|file| (file.path, file.local_only))
        .collect()
}

fn pair(root: &std::path::Path) -> (Vault, Vault) {
    let a = device(root, "a");
    a.publish_factory_policy().unwrap();
    let b = second_device(root, "b", &a);
    exchange(&a, &b);
    (a, b)
}

fn policy(vault: &Vault, patterns: &[&str], rule_files: &[&str]) {
    let mut policy = vault.vault_policy().unwrap();
    policy.local_only_patterns = patterns.iter().map(|p| (*p).to_owned()).collect();
    policy.local_only_rule_files = rule_files.iter().map(|p| (*p).to_owned()).collect();
    vault.set_vault_policy(policy).unwrap();
}

#[test]
fn factory_policy_is_published_and_synchronized() {
    let root = tempfile::tempdir().unwrap();
    let (a, b) = pair(root.path());
    let factory = VaultPolicy::factory();
    for vault in [&a, &b] {
        let policy = vault.vault_policy().unwrap();
        assert_eq!(policy.local_only_patterns, factory.local_only_patterns);
        assert_eq!(policy.local_only_rule_files, [".cipherfs-local"]);
        assert_eq!(
            policy.local_only_patterns,
            [
                ".DS_Store",
                "._*",
                "Thumbs.db",
                "desktop.ini",
                ".Spotlight-V100",
                ".Trashes",
                ".fseventsd",
                "$RECYCLE.BIN"
            ]
        );
    }
    // A plain vault has no implicit list.
    let plain = device(root.path(), "plain");
    assert!(plain.vault_policy().unwrap().local_only_patterns.is_empty());
    plain.write_file(".DS_Store", b"x").unwrap();
    assert_eq!(flags(&plain, ""), [(".DS_Store".to_owned(), false)]);
}

#[test]
fn invalid_policies_are_rejected_when_published() {
    let root = tempfile::tempdir().unwrap();
    let (a, _) = pair(root.path());
    for bad in [
        vec!["{unclosed".to_owned()],
        vec!["".to_owned()],
        vec!["# comment".to_owned()],
        vec!["two\nlines".to_owned()],
        vec!["a".repeat(1025)],
        (0..257).map(|index| format!("p{index}")).collect(),
    ] {
        let mut candidate = a.vault_policy().unwrap();
        candidate.local_only_patterns = bad;
        assert!(a.set_vault_policy(candidate).is_err());
    }
    for bad in [
        vec!["a/b".to_owned()],
        vec!["..".to_owned()],
        vec![String::new()],
    ] {
        let mut candidate = a.vault_policy().unwrap();
        candidate.local_only_rule_files = bad;
        assert!(a.set_vault_policy(candidate).is_err());
    }
    assert!(a.set_local_only_patterns(&["[z-a]".to_owned()]).is_err());
    assert_eq!(a.vault_policy().unwrap(), VaultPolicy::factory());
}

#[test]
fn matching_files_stay_local_and_never_enter_the_signed_log() {
    let root = tempfile::tempdir().unwrap();
    let (a, b) = pair(root.path());
    a.write_file("notes.txt", b"synced").unwrap();
    exchange(&a, &b);
    let frontier = a.local_frontier().unwrap();
    let unsynced = a.only_local_versions().unwrap();
    a.write_file(".DS_Store", b"finder state").unwrap();
    a.write_file("docs/._resource", b"fork").unwrap();
    a.write_file("docs/Thumbs.db", b"thumbs").unwrap();
    assert_eq!(a.local_frontier().unwrap(), frontier);
    assert_eq!(
        flags(&a, ""),
        [
            (".DS_Store".to_owned(), true),
            ("docs/._resource".to_owned(), true),
            ("docs/Thumbs.db".to_owned(), true),
            ("notes.txt".to_owned(), false),
        ]
    );
    let info = a.get_file_info(".DS_Store").unwrap();
    assert!(info.local_only && info.size == 12 && info.heads.is_empty());
    assert!(!a.get_file_info("notes.txt").unwrap().local_only);
    assert!(a.exists("docs/._resource").unwrap());
    assert_eq!(a.read_file(".DS_Store").unwrap(), b"finder state");
    assert_eq!(a.read_range("docs/Thumbs.db", 2, 3).unwrap(), b"umb");
    let entry = a.get_entry_info("docs/._resource").unwrap();
    assert!(entry.local_only && entry.kind == EntryKind::File);
    // The implied directory is local-only too, and shows in listings.
    assert!(a.get_entry_info("docs").unwrap().local_only);
    let root_listing: Vec<_> = a
        .list("")
        .unwrap()
        .into_iter()
        .map(|entry| (entry.path, entry.local_only))
        .collect();
    assert_eq!(
        root_listing,
        [
            (".DS_Store".to_owned(), true),
            ("docs".to_owned(), true),
            ("notes.txt".to_owned(), false)
        ]
    );
    // Other devices never see them, and the log carries no mention.
    exchange(&a, &b);
    assert_eq!(flags(&b, ""), [("notes.txt".to_owned(), false)]);
    assert!(!b.exists(".DS_Store").unwrap());
    assert!(b.list_directory("docs").is_err());
    for segment in a.local_frontier().unwrap() {
        for (hash, _) in a.segment_units(&segment.device, segment.seq).unwrap() {
            assert!(!a.content_units(".DS_Store").unwrap().contains(&hash));
        }
    }
    // No history, trash, conflicts or purge candidates.
    assert!(a.file_history(".DS_Store").is_err());
    assert!(a.list_trash("").unwrap().is_empty());
    assert!(a.conflicts("").unwrap().is_empty());
    assert_eq!(a.only_local_versions().unwrap(), unsynced);
}

#[test]
fn a_local_file_and_a_shared_file_with_the_same_bytes_name_their_units_apart() {
    let root = tempfile::tempdir().unwrap();
    let (a, _) = pair(root.path());
    let bytes = vec![7u8; 300_000];
    a.write_file(".DS_Store", &bytes).unwrap();
    a.write_file("notes.bin", &bytes).unwrap();
    a.write_file("again.bin", &bytes).unwrap();
    let local = a.content_units(".DS_Store").unwrap();
    let shared = a.content_units("notes.bin").unwrap();
    // Units are named by plaintext: two shared copies agree, and a
    // local-only copy is named with the device-local key instead.
    assert_eq!(a.content_units("again.bin").unwrap(), shared);
    assert!(local.iter().all(|unit| !shared.contains(unit)));
    assert_eq!(a.read_file(".DS_Store").unwrap(), bytes);
    assert_eq!(a.read_file("notes.bin").unwrap(), bytes);
    // A handle write to the local file keeps local names.
    let handle = a.open_file_handle(".DS_Store").unwrap();
    handle.write_range(0, &[9; 10]).unwrap();
    handle.flush().unwrap();
    drop(handle);
    let rewritten = a.content_units(".DS_Store").unwrap();
    assert!(rewritten.iter().all(|unit| !shared.contains(unit)));
}

#[test]
fn a_local_file_has_one_version_overwrite_replaces_and_delete_removes() {
    let root = tempfile::tempdir().unwrap();
    let (a, _) = pair(root.path());
    a.write_file(".DS_Store", &vec![1u8; 200_000]).unwrap();
    let first = a.content_units(".DS_Store").unwrap();
    assert!(a.is_content_cached(".DS_Store").unwrap());
    a.write_file(".DS_Store", b"second").unwrap();
    assert_eq!(a.read_file(".DS_Store").unwrap(), b"second");
    assert_eq!(flags(&a, ""), [(".DS_Store".to_owned(), true)]);
    assert_ne!(a.content_units(".DS_Store").unwrap(), first);
    for unit in &first {
        assert!(
            a.get_cached_ciphertext(unit).unwrap().is_none(),
            "the old body is released locally"
        );
    }
    a.set_mtime(".DS_Store", 5).unwrap();
    a.set_executable(".DS_Store", true).unwrap();
    let info = a.get_file_info(".DS_Store").unwrap();
    assert_eq!(
        (info.mtime_ns, info.executable, info.local_only),
        (5, true, true)
    );
    a.append_file(".DS_Store", b"+tail").unwrap();
    a.write_range(".DS_Store", 0, b"S").unwrap();
    a.truncate_file(".DS_Store", 9).unwrap();
    assert_eq!(a.read_file(".DS_Store").unwrap(), b"Second+ta");
    let units = a.content_units(".DS_Store").unwrap();
    a.delete_file(".DS_Store").unwrap();
    assert!(!a.exists(".DS_Store").unwrap());
    assert!(matches!(a.read_file(".DS_Store"), Err(Error::NotFound(_))));
    for unit in &units {
        assert!(a.get_cached_ciphertext(unit).unwrap().is_none());
    }
    assert!(a.list_trash("").unwrap().is_empty());
}

#[test]
fn local_only_state_persists_and_survives_reference_rebuild_and_eviction() {
    let root = tempfile::tempdir().unwrap();
    let (a, _) = pair(root.path());
    let large = (0..300_000u32).map(|n| (n % 251) as u8).collect::<Vec<_>>();
    a.write_file("big.DS_Store", &large).unwrap();
    a.write_file("._small", b"small").unwrap();
    a.rebuild_content_references().unwrap();
    a.maintain_retirements().unwrap();
    a.evict_read_cache().unwrap();
    a.set_role(cipherfs::core::Role::Partial).unwrap();
    a.evict_read_cache().unwrap();
    let path = root.path().join("a");
    drop(a);
    let a = Vault::open(&path, "password").unwrap();
    assert_eq!(a.read_file("._small").unwrap(), b"small");
    assert_eq!(a.read_file("big.DS_Store").unwrap().len(), large.len());
    assert!(
        flags(&a, "")
            .iter()
            .any(|(path, local)| path == "._small" && *local)
    );
}

#[test]
fn directories_follow_the_rules_and_their_children_inherit_the_state() {
    let root = tempfile::tempdir().unwrap();
    let (a, b) = pair(root.path());
    policy(&a, &[".DS_Store", "target/"], &[]);
    exchange(&a, &b);
    a.create_directory("src").unwrap();
    a.create_directory("target").unwrap();
    a.create_directory("target/debug").unwrap();
    a.write_file("target/debug/app.o", b"object").unwrap();
    a.write_file("target/readme.txt", b"inherits the state")
        .unwrap();
    a.write_file("src/main.rs", b"fn main() {}").unwrap();
    a.write_file("src/.DS_Store", b"junk").unwrap();
    exchange(&a, &b);
    let top: Vec<_> = a
        .list("")
        .unwrap()
        .into_iter()
        .map(|entry| (entry.path, entry.local_only))
        .collect();
    assert_eq!(
        top,
        [("src".to_owned(), false), ("target".to_owned(), true)]
    );
    assert!(a.get_entry_info("target/debug").unwrap().local_only);
    assert_eq!(
        flags(&a, "target"),
        [
            ("target/debug/app.o".to_owned(), true),
            ("target/readme.txt".to_owned(), true)
        ]
    );
    // A local-only file inside a shared directory.
    let src: Vec<_> = a
        .list("src")
        .unwrap()
        .into_iter()
        .map(|entry| (entry.path, entry.local_only))
        .collect();
    assert_eq!(
        src,
        [
            ("src/.DS_Store".to_owned(), true),
            ("src/main.rs".to_owned(), false)
        ]
    );
    // Other devices see the shared tree only.
    assert_eq!(flags(&b, ""), [("src/main.rs".to_owned(), false)]);
    assert!(b.list_directory("target").is_err());
    assert_eq!(b.list("src").unwrap().len(), 1);
    // Local directories behave like directories.
    assert!(matches!(
        a.create_directory("target"),
        Err(Error::AlreadyExists(_))
    ));
    assert!(matches!(
        a.remove_empty_directory("target"),
        Err(Error::DirectoryNotEmpty)
    ));
    a.rename_directory("target", "out", false).unwrap();
    assert!(a.get_entry_info("out").unwrap().local_only);
    assert_eq!(a.read_file("out/debug/app.o").unwrap(), b"object");
    assert!(!a.exists("target/debug/app.o").unwrap());
    // Renaming keeps the state even into a name the rules would publish.
    a.rename_directory("out", "src/artifacts", false).unwrap();
    assert!(a.get_entry_info("src/artifacts").unwrap().local_only);
    exchange(&a, &b);
    assert_eq!(b.list("src").unwrap().len(), 1);
    a.remove_directory("src/artifacts").unwrap();
    assert!(a.list_directory("src/artifacts").is_err());
    assert!(!a.exists("src/artifacts/debug/app.o").unwrap());
    // Removing the shared directory removes the local-only files inside it.
    a.remove_directory("src").unwrap();
    assert!(!a.exists("src/.DS_Store").unwrap());
    assert!(matches!(a.list_directory("src"), Err(Error::NotFound(_))));
}

#[test]
fn rules_apply_in_priority_order_with_nearest_rule_file_winning() {
    let root = tempfile::tempdir().unwrap();
    let (a, _) = pair(root.path());
    policy(&a, &["*.log", "build/", "*.cache"], &[".cipherfs-local"]);
    a.set_local_only_patterns(&["!keep.log".to_owned(), "*.tmp".to_owned()])
        .unwrap();
    assert_eq!(a.local_only_patterns().unwrap(), ["!keep.log", "*.tmp"]);
    a.write_file(
        ".cipherfs-local",
        b"# root rules\n!pinned.cache\nprivate/\n",
    )
    .unwrap();
    a.write_file("sub/.cipherfs-local", b"*.gen\n*.cache\n!pinned.cache\n")
        .unwrap();
    a.write_file("sub/deep/.cipherfs-local", b"!*.gen\n")
        .unwrap();
    // The rule files themselves are ordinary synchronized files.
    assert!(!a.get_file_info(".cipherfs-local").unwrap().local_only);
    let local = |path: &str| {
        a.write_file(path, b"x").unwrap();
        a.get_file_info(path).unwrap().local_only
    };
    // Policy patterns, then device patterns negate or add.
    assert!(local("debug.log"));
    assert!(!local("keep.log"));
    assert!(local("scratch.tmp"));
    assert!(local("build/output"));
    // Root rule file re-includes and ignores.
    assert!(!local("pinned.cache"));
    assert!(local("private/secret"));
    // The nearest directory wins, with negation.
    assert!(local("sub/a.gen"));
    assert!(!local("sub/deep/a.gen"));
    assert!(!local("sub/pinned.cache"));
    assert!(local("sub/other.cache"));
    // An ignored parent cannot be re-included by a negation.
    assert!(local("build/keep.log"));
    // Changing a rule file takes effect for the next creation only.
    a.write_file(".cipherfs-local", b"!pinned.cache\nprivate/\n*.fresh\n")
        .unwrap();
    assert!(local("new.fresh"));
    assert!(a.get_file_info("private/secret").unwrap().local_only);
    a.write_file(".cipherfs-local", b"").unwrap();
    assert!(!local("another.fresh"));
    // Children of a local-only directory stay local-only.
    assert!(local("private/second"));
    // Already created entries keep their state when a rule disappears.
    assert!(a.get_file_info("private/secret").unwrap().local_only);
    assert!(a.get_file_info("new.fresh").unwrap().local_only);
}

#[test]
fn a_published_entry_at_the_same_path_wins_and_directories_merge() {
    let root = tempfile::tempdir().unwrap();
    let (a, b) = pair(root.path());
    a.write_file("clash/._item", b"local copy").unwrap();
    a.write_file("clash/own.log", b"stay").unwrap();
    policy(&a, &["._*", ".DS_Store"], &[]);
    exchange(&a, &b);
    a.write_file(".DS_Store", &vec![9u8; 100_000]).unwrap();
    let local_units = a.content_units(".DS_Store").unwrap();
    b.write_file_with(
        "clash/._item",
        b"published by b",
        ContentType::Detect,
        Publish::Force,
    )
    .unwrap();
    b.write_file("clash/other.txt", b"merge").unwrap();
    b.write_file_with(
        ".DS_Store",
        b"published .DS_Store",
        ContentType::Detect,
        Publish::Force,
    )
    .unwrap();
    exchange(&a, &b);
    // b's files replaced a's local-only files at the same paths.
    assert_eq!(a.read_file("clash/._item").unwrap(), b"published by b");
    assert!(!a.get_file_info("clash/._item").unwrap().local_only);
    assert_eq!(a.read_file(".DS_Store").unwrap(), b"published .DS_Store");
    assert!(!a.get_file_info(".DS_Store").unwrap().local_only);
    for unit in local_units {
        assert!(a.get_cached_ciphertext(&unit).unwrap().is_none());
    }
    // The directory merged; the local-only file inside it survives.
    assert!(!a.get_entry_info("clash").unwrap().local_only);
    assert_eq!(
        flags(&a, "clash"),
        [
            ("clash/._item".to_owned(), false),
            ("clash/other.txt".to_owned(), false),
            ("clash/own.log".to_owned(), true),
        ]
    );
    assert_eq!(flags(&b, "clash").len(), 2);
}

#[test]
fn publish_force_bypasses_the_rules_for_files_directories_and_replacements() {
    let root = tempfile::tempdir().unwrap();
    let (a, b) = pair(root.path());
    a.write_file_with(
        ".DS_Store",
        b"published on purpose",
        ContentType::Detect,
        Publish::Force,
    )
    .unwrap();
    a.create_directory_with_publish("Thumbs.db", Publish::Force)
        .unwrap();
    a.create_file_with_publish("desktop.ini", true, false, Publish::Force)
        .unwrap();
    exchange(&a, &b);
    for vault in [&a, &b] {
        assert!(!vault.get_file_info(".DS_Store").unwrap().local_only);
        assert!(!vault.get_entry_info("Thumbs.db").unwrap().local_only);
        assert!(!vault.get_file_info("desktop.ini").unwrap().local_only);
    }
    assert_eq!(b.read_file(".DS_Store").unwrap(), b"published on purpose");
    // A forced write over a local-only file publishes and releases it.
    a.write_file("._local", b"local").unwrap();
    assert!(a.get_file_info("._local").unwrap().local_only);
    a.write_file_with(
        "._local",
        b"now published",
        ContentType::Detect,
        Publish::Force,
    )
    .unwrap();
    assert!(!a.get_file_info("._local").unwrap().local_only);
    exchange(&a, &b);
    assert_eq!(b.read_file("._local").unwrap(), b"now published");
    // An existing published file is never affected by the rules.
    a.write_file(".DS_Store", b"still published").unwrap();
    assert!(!a.get_file_info(".DS_Store").unwrap().local_only);
}

#[test]
fn export_leaves_local_only_entries_out_unless_asked() {
    let root = tempfile::tempdir().unwrap();
    let (a, _) = pair(root.path());
    a.write_file("kept.txt", b"kept").unwrap();
    a.write_file("dir/.DS_Store", b"local").unwrap();
    a.create_directory("dir/._local_dir").unwrap();
    let plain = root.path().canonicalize().unwrap().join("plain");
    a.export_plaintext(&plain, ExportOptions::default())
        .unwrap();
    assert_eq!(std::fs::read(plain.join("kept.txt")).unwrap(), b"kept");
    assert!(!plain.join("dir").exists());
    let full = root.path().canonicalize().unwrap().join("full");
    let report = a
        .export_plaintext(
            &full,
            ExportOptions {
                include_local_only: true,
                ..ExportOptions::default()
            },
        )
        .unwrap();
    assert_eq!(report.files, 2);
    assert_eq!(std::fs::read(full.join("dir/.DS_Store")).unwrap(), b"local");
    assert!(full.join("dir/._local_dir").is_dir());
}

#[test]
fn handles_ranges_and_orphans_work_on_local_only_files() {
    let root = tempfile::tempdir().unwrap();
    let (a, _) = pair(root.path());
    a.create_file(".DS_Store", true, false).unwrap();
    let handle = a
        .open_file_handle_with_options(".DS_Store", false, false, false)
        .unwrap();
    assert!(handle.info().unwrap().local_only);
    handle.write_range(0, b"abcdef").unwrap();
    assert_eq!(handle.append(b"ghi").unwrap(), 6);
    handle.truncate(8).unwrap();
    let mut out = Vec::new();
    handle.read_to_writer(&mut out).unwrap();
    assert_eq!(out, b"abcdefgh");
    handle.flush().unwrap();
    // A second path-based writer is seen by the open handle.
    a.write_range(".DS_Store", 0, b"XY").unwrap();
    out.clear();
    handle.read_to_writer(&mut out).unwrap();
    assert_eq!(out, b"XYcdefgh");
    // Renaming keeps the handle attached and the state local.
    a.move_file(".DS_Store", "moved/._renamed").unwrap();
    assert_eq!(handle.info().unwrap().path, "moved/._renamed");
    assert!(handle.is_linked().unwrap());
    handle.write_range(2, b"!!").unwrap();
    handle.flush().unwrap();
    assert_eq!(&a.read_file("moved/._renamed").unwrap()[..4], b"XY!!");
    assert!(a.get_file_info("moved/._renamed").unwrap().local_only);
    // Deleting leaves an orphan that still reads and writes.
    a.delete_file("moved/._renamed").unwrap();
    assert!(!handle.is_linked().unwrap());
    handle.write_range(0, b"orphan").unwrap();
    out.clear();
    handle.read_to_writer(&mut out).unwrap();
    assert_eq!(&out[..6], b"orphan");
    assert!(!a.exists("moved/._renamed").unwrap());
    // Truncating open of a missing local-only file creates it local-only.
    let created = a
        .open_file_handle_with_options("._created", true, true, true)
        .unwrap();
    assert!(created.info().unwrap().local_only);
}

#[test]
fn copies_moves_and_batches_respect_where_the_entry_lives() {
    let root = tempfile::tempdir().unwrap();
    let (a, b) = pair(root.path());
    a.write_file("shared.txt", b"shared").unwrap();
    a.write_file("._local", b"local").unwrap();
    // Copying a shared file onto a matching name is created local-only.
    a.copy_file("shared.txt", ".DS_Store").unwrap();
    assert!(a.get_file_info(".DS_Store").unwrap().local_only);
    // Copying a local-only file to an ordinary name is an ordinary file.
    a.copy_file("._local", "copy.txt").unwrap();
    assert!(!a.get_file_info("copy.txt").unwrap().local_only);
    // Copies across the local-only boundary rewrite the plaintext: the same
    // bytes, but no unit is shared between local-only and shared content.
    assert_eq!(a.read_file(".DS_Store").unwrap(), b"shared");
    assert_eq!(a.read_file("copy.txt").unwrap(), b"local");
    let units = |path: &str| -> std::collections::BTreeSet<[u8; 32]> {
        a.content_units(path).unwrap().into_iter().collect()
    };
    assert!(units("shared.txt").is_disjoint(&units(".DS_Store")));
    assert!(units("._local").is_disjoint(&units("copy.txt")));
    // Copying contents into an existing file across the boundary does too.
    a.write_file("._target", b"old").unwrap();
    a.copy_file_contents("shared.txt", "._target").unwrap();
    assert_eq!(a.read_file("._target").unwrap(), b"shared");
    assert!(a.get_file_info("._target").unwrap().local_only);
    assert!(units("shared.txt").is_disjoint(&units("._target")));
    // Within one side a copy still reuses the units.
    a.copy_file("shared.txt", "shared-copy.txt").unwrap();
    assert_eq!(units("shared.txt"), units("shared-copy.txt"));
    // Moving keeps the state in both directions.
    a.move_file("._local", "renamed.txt").unwrap();
    assert!(a.get_file_info("renamed.txt").unwrap().local_only);
    a.move_file("shared.txt", "Thumbs.db").unwrap();
    assert!(!a.get_file_info("Thumbs.db").unwrap().local_only);
    // Overwriting a local-only destination with a shared source replaces it.
    a.write_file("source.txt", b"src").unwrap();
    assert!(a.move_file("source.txt", "renamed.txt").is_err());
    a.move_file_with_overwrite("source.txt", "renamed.txt", true)
        .unwrap();
    assert!(!a.get_file_info("renamed.txt").unwrap().local_only);
    // Batches mix both kinds.
    a.write_file("._one", b"1").unwrap();
    a.write_file("two.txt", b"2").unwrap();
    assert_eq!(
        a.move_files_batch(&[("._one", "._uno"), ("two.txt", "dos.txt"), ("absent", "x")])
            .unwrap(),
        2
    );
    assert!(a.get_file_info("._uno").unwrap().local_only);
    assert_eq!(
        a.delete_files_batch(&["._uno", "dos.txt", "absent"])
            .unwrap(),
        2
    );
    exchange(&a, &b);
    assert!(!b.exists("._uno").unwrap() && !b.exists(".DS_Store").unwrap());
    assert!(b.exists("copy.txt").unwrap() && b.exists("renamed.txt").unwrap());
}
