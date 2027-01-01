//! Two independently opened CLI clients synchronize index and content
//! through opaque objects in a directory store.

use super::{TestVault, assert_failure, assert_success};
use cipherfs::core::Vault;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

fn synchronize(vault: &TestVault, store: &Path) -> Output {
    let output = vault
        .run(&["sync", "directory", "--store-dir", store.to_str().unwrap()])
        .unwrap();
    assert_success(&output).unwrap();
    output
}

fn put(vault: &TestVault, path: &str, bytes: &[u8]) {
    let source = vault.path.join("../source.bin");
    fs::write(&source, bytes).unwrap();
    assert_success(
        &vault
            .run(&[
                "put",
                "--source",
                source.to_str().unwrap(),
                "--target",
                path,
            ])
            .unwrap(),
    )
    .unwrap();
}

fn read(vault: &TestVault, path: &str) -> Vec<u8> {
    let output = vault.run(&["read", "--path", path]).unwrap();
    assert_success(&output).unwrap();
    output.stdout
}

fn add_store(vault: &TestVault, store: &Path) -> String {
    let output = vault
        .run(&[
            "store",
            "add",
            "directory",
            "--dir",
            store.to_str().unwrap(),
        ])
        .unwrap();
    assert_success(&output).unwrap();
    String::from_utf8(output.stdout)
        .unwrap()
        .split_whitespace()
        .last()
        .unwrap()
        .to_owned()
}

/// Read with the store configured only for this read.
fn read_via_store(vault: &TestVault, path: &str, store: &Path) -> Vec<u8> {
    let id = add_store(vault, store);
    let output = vault.run(&["read", "--path", path]).unwrap();
    assert_success(&output).unwrap();
    assert_success(&vault.run(&["store", "remove", "--id", &id]).unwrap()).unwrap();
    output.stdout
}

/// A partial device keeps only what it reads.
fn make_partial(vault: &TestVault) {
    assert_success(&vault.run(&["role", "set", "partial"]).unwrap()).unwrap();
}

/// A device's concurrent write stays in the shared history of the file.
fn assert_owned_content_retained(client: &TestVault, path: &str, bytes: &[u8]) {
    let vault = Vault::open(&client.path, &client.password).unwrap();
    assert!(
        vault
            .file_history(path)
            .unwrap()
            .into_iter()
            .any(|version| {
                let mut content = Vec::new();
                !version.is_tombstone
                    && vault
                        .read_version_to_writer(&version.version, &mut content)
                        .is_ok()
                    && content == bytes
            }),
        "client lost its own concurrent version"
    );
}

fn file_paths(vault: &TestVault) -> Vec<String> {
    let output = vault.run(&["list"]).unwrap();
    assert_success(&output).unwrap();
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| line.strip_prefix("   📄 "))
        .map(|line| line.split(" (").next().unwrap_or(line).to_owned())
        .collect()
}

fn stored_objects(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    fn visit(root: &Path, path: &Path, objects: &mut Vec<(PathBuf, Vec<u8>)>) {
        for entry in fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                visit(root, &entry.path(), objects);
            } else {
                objects.push((
                    entry.path().strip_prefix(root).unwrap().to_owned(),
                    fs::read(entry.path()).unwrap(),
                ));
            }
        }
    }
    let mut objects = Vec::new();
    visit(root, root, &mut objects);
    objects.sort_by(|left, right| left.0.cmp(&right.0));
    objects
}

#[test]
fn standalone_get_fetches_uncached_content_from_configured_store() {
    let source = TestVault::new().unwrap();
    let file_reader = source.create_replica().unwrap();
    let stdout_reader = source.create_replica().unwrap();
    let store = source.path.join("../get-objects");
    fs::create_dir(&store).unwrap();
    let expected: Vec<_> = (0..131_071).map(|index| (index % 251) as u8).collect();
    put(&source, "/uncached.bin", &expected);
    synchronize(&source, &store);
    for reader in [&file_reader, &stdout_reader] {
        make_partial(reader);
        synchronize(reader, &store);
        // No owner is running, and this client has only synchronized metadata.
        assert_failure(&reader.run(&["read", "--path", "/uncached.bin"]).unwrap()).unwrap();
        add_store(reader, &store);
    }
    let output_path = file_reader.path.join("../get-export.bin");
    assert_success(
        &file_reader
            .run(&[
                "get",
                "--source",
                "/uncached.bin",
                "--target",
                output_path.to_str().unwrap(),
            ])
            .unwrap(),
    )
    .unwrap();
    assert_eq!(fs::read(output_path).unwrap(), expected);
    let output = stdout_reader
        .run(&["get", "--source", "/uncached.bin", "--target", "-"])
        .unwrap();
    assert_success(&output).unwrap();
    assert_eq!(output.stdout, expected);
}

#[test]
fn real_cli_clients_sync_index_and_content_through_a_directory_store() {
    let a = TestVault::new().unwrap();
    let b = a.create_replica().unwrap();
    let full = a.create_replica().unwrap();
    make_partial(&b);
    let store = a.path.join("../objects");
    fs::create_dir(&store).unwrap();
    let sizes = [0, 4096 - 1, 4096, 65536, 65536 + 1];
    for size_bytes in sizes {
        let data: Vec<_> = (0..size_bytes).map(|index| (index % 251) as u8).collect();
        put(&a, &format!("/file-{size_bytes}"), &data);
    }
    synchronize(&a, &store);
    synchronize(&b, &store);
    // A full device fetches all content during its sync.
    synchronize(&full, &store);
    for size_bytes in sizes {
        let expected: Vec<_> = (0..size_bytes).map(|index| (index % 251) as u8).collect();
        assert_eq!(read(&full, &format!("/file-{size_bytes}")), expected);
    }
    // A partial device has only the index until it reads through a store.
    for size_bytes in sizes {
        let path = format!("/file-{size_bytes}");
        let output = b.run(&["read", "--path", &path]).unwrap();
        if size_bytes == 0 {
            assert_success(&output).unwrap();
        } else {
            assert_failure(&output).unwrap();
        }
        assert!(output.stdout.is_empty());
        let vault = Vault::open(&b.path, &b.password).unwrap();
        assert_eq!(vault.get_file_info(&path).unwrap().size, size_bytes as u64);
    }
    // The store also holds the content; reads fetch it from there.
    for size_bytes in sizes {
        let expected: Vec<_> = (0..size_bytes).map(|index| (index % 251) as u8).collect();
        let path = format!("/file-{size_bytes}");
        assert_eq!(read_via_store(&b, &path, &store), expected);
        assert_eq!(read(&b, &path), expected);
    }
    // More rounds let every device see the others' segments and positions.
    for client in [&a, &b, &full, &a, &b, &full] {
        synchronize(client, &store);
    }
    let before = stored_objects(&store);
    assert!(!before.is_empty());
    assert!(before.iter().any(|(path, _)| path.starts_with("p")));
    assert!(
        before
            .iter()
            .all(|(path, _)| path.extension().is_none_or(|extension| extension != "redb"))
    );
    for client in [&a, &b, &a, &b] {
        let output = synchronize(client, &store);
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.contains("Uploaded index segments: 0"));
        assert!(stdout.contains("Applied index segments: 0"));
    }
    assert_eq!(stored_objects(&store), before);
    // Copy, rename, and deletion also travel as signed segments.
    assert_success(
        &b.run(&["copy", "--source", "/file-65537", "--target", "/copied"])
            .unwrap(),
    )
    .unwrap();
    assert_success(
        &b.run(&["move", "--source", "/file-4096", "--target", "/renamed"])
            .unwrap(),
    )
    .unwrap();
    assert_success(&b.run(&["delete", "--path", "/file-65536"]).unwrap()).unwrap();
    synchronize(&b, &store);
    synchronize(&a, &store);
    assert_eq!(file_paths(&a), file_paths(&b));
    assert_eq!(read(&a, "/copied"), read(&b, "/file-65537"));
    assert_eq!(read(&a, "/renamed").len(), 4096);
    assert!(
        !file_paths(&a)
            .iter()
            .any(|path| path == "file-4096" || path == "file-65536")
    );
}

#[test]
fn real_cli_offline_concurrent_writes_keep_both_versions_without_conflict_copies() {
    let a = TestVault::new().unwrap();
    let b = a.create_replica().unwrap();
    make_partial(&b);
    let store = a.path.join("../objects");
    fs::create_dir(&store).unwrap();
    put(&a, "/document", b"initial");
    synchronize(&a, &store);
    synchronize(&b, &store);
    let a_content = vec![11; 4096];
    let b_content = vec![22; 65536 + 1];
    put(&a, "/document", &a_content);
    put(&b, "/document", &b_content);
    for client in [&a, &b, &a, &b] {
        synchronize(client, &store);
    }
    let paths = file_paths(&a);
    assert_eq!(paths, file_paths(&b));
    assert_eq!(paths, vec!["document"]);
    assert_owned_content_retained(&a, "/document", &a_content);
    assert_owned_content_retained(&b, "/document", &b_content);
    assert_eq!(
        read_via_store(&a, "/document", &store),
        read_via_store(&b, "/document", &store)
    );
    put(&a, "/document", b"resolved");
    synchronize(&a, &store);
    synchronize(&b, &store);
    assert_eq!(file_paths(&a), vec!["document"]);
    assert_eq!(file_paths(&a), file_paths(&b));
    let missing = b.run(&["read", "--path", "/document"]).unwrap();
    assert_failure(&missing).unwrap();
    assert!(missing.stdout.is_empty());
    assert_eq!(read_via_store(&b, "/document", &store), b"resolved");
}

#[test]
fn failed_cli_sync_keeps_local_content_and_can_retry_after_store_creation() {
    let a = TestVault::new().unwrap();
    let b = a.create_replica().unwrap();
    make_partial(&b);
    let store = a.path.join("../missing-objects");
    let content = vec![37; 65536 + 1];
    put(&a, "/retry", &content);
    let failed = a
        .run(&["sync", "directory", "--store-dir", store.to_str().unwrap()])
        .unwrap();
    assert_failure(&failed).unwrap();
    assert!(failed.stdout.is_empty());
    assert!(!store.exists());
    assert_eq!(read(&a, "/retry"), content);
    fs::create_dir(&store).unwrap();
    synchronize(&a, &store);
    synchronize(&b, &store);
    let missing = b.run(&["read", "--path", "/retry"]).unwrap();
    assert_failure(&missing).unwrap();
    assert!(missing.stdout.is_empty());
    assert_eq!(read_via_store(&b, "/retry", &store), content);
    for invalid_store in [&a.path, &b.path, &a.path.join("storage")] {
        let had_index = invalid_store.join("i").exists();
        let failed = a
            .run(&[
                "sync",
                "directory",
                "--store-dir",
                invalid_store.to_str().unwrap(),
            ])
            .unwrap();
        assert_failure(&failed).unwrap();
        assert!(failed.stdout.is_empty());
        assert_eq!(invalid_store.join("i").exists(), had_index);
    }
}

#[test]
fn recovery_join_with_a_wrong_key_creates_no_device() {
    let a = TestVault::new().unwrap();
    let destination = a.path.join("../wrong-password-device");
    let failed = std::process::Command::new(env!("CARGO_BIN_EXE_cipherfs"))
        .args([
            "join",
            "--path",
            destination.to_str().unwrap(),
            "--init-info",
            a.path.join("init-info.json").to_str().unwrap(),
            "--recovery-key",
        ])
        .env("CIPHERFS_PASSWORD_SECRET", "new-password")
        .env("CIPHERFS_RECOVERY_KEY_SECRET", "invalid")
        .output()
        .unwrap();
    assert_failure(&failed).unwrap();
    assert!(failed.stdout.is_empty());
    assert!(!destination.exists());
}
