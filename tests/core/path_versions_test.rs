//! Shared history paging includes deleted/reused paths without directory markers.
#![allow(clippy::unwrap_used)]
use cipherfs::core::{ContentType, Publish, Vault};

#[test]
fn exact_commit_ids_and_path_history_survive_delete_recreate_and_paging() {
    let root = tempfile::tempdir().unwrap();
    let vault = Vault::create(root.path(), "password").unwrap();
    let stage = vault
        .prepare_write("key")
        .unwrap()
        .read_from_reader(b"first".as_slice())
        .unwrap();
    let first = vault.commit_write_version(stage).unwrap();
    assert_eq!(first, vault.head("key").unwrap().version);
    vault.write_file("key", b"second").unwrap();
    let second = vault.head("key").unwrap().version;
    vault.delete_file("key").unwrap();
    vault.write_file("key", b"recreated").unwrap();
    let third = vault.head("key").unwrap().version;
    vault.create_directory("directory").unwrap();
    let all = vault.list_path_versions_page("", None, None, 1024).unwrap();
    assert!(!all.has_more);
    assert_eq!(all.entries.len(), 4);
    assert!(all.entries.iter().all(|r| r.path == "key"));
    assert!(all.entries.iter().any(|r| r.version == first));
    assert!(all.entries.iter().any(|r| r.version == second));
    assert!(all.entries.iter().any(|r| r.version == third));
    assert_eq!(all.entries.iter().filter(|r| r.is_tombstone).count(), 1);
    let mut after = None;
    let mut paged = Vec::new();
    loop {
        let page = vault
            .list_path_versions_page("", after.as_ref().map(|_| "key"), after.as_ref(), 1)
            .unwrap();
        assert_eq!(page.entries.len(), 1);
        let next = page.entries[0].version;
        paged.extend(page.entries);
        if !page.has_more {
            break;
        }
        after = Some(next);
    }
    assert_eq!(paged, all.entries);
    assert!(
        vault
            .list_path_versions_page("", Some("wrong"), Some(&first), 1)
            .is_err()
    );
    assert!(
        vault
            .list_path_versions_page("", None, Some(&first), 1)
            .is_err()
    );
    assert!(vault.list_path_versions_page("", None, None, 0).is_err());
    assert!(
        vault
            .list_path_versions_page("", Some("key"), None, 1)
            .unwrap()
            .entries
            .is_empty()
    );
    vault.set_local_only_patterns(&["local".into()]).unwrap();
    let stage = vault
        .prepare_write_with("local", ContentType::Detect, Publish::Rules)
        .unwrap()
        .read_from_reader(b"local".as_slice())
        .unwrap();
    let local = vault.commit_write_version(stage).unwrap();
    assert_eq!(local, vault.head("local").unwrap().version);
    assert_eq!(
        vault
            .list_path_versions_page("local", None, None, 1)
            .unwrap()
            .entries
            .len(),
        0
    );
}

#[test]
fn pinned_local_version_stays_readable_after_replacement() {
    let root = tempfile::tempdir().unwrap();
    let vault = Vault::create(root.path(), "password").unwrap();
    vault.set_local_only_patterns(&["local".into()]).unwrap();
    vault.write_file("local", b"original").unwrap();
    let version = vault.head("local").unwrap().version;
    let handle = vault.open_head_handle("local", &version).unwrap();
    vault.write_file("local", b"replacement").unwrap();
    let mut bytes = Vec::new();
    handle.read_to_writer(&mut bytes).unwrap();
    assert_eq!(bytes, b"original");
    assert!(handle.info().unwrap().local_only);
}
