//! Default handle writes remain private until an explicit publication barrier.
#![allow(clippy::unwrap_used)]

use cipherfs::core::{Vault, VaultWriteOptions, chunking::ChunkingStrategy};

#[test]
fn f7_regression_resumed_tail_overwrites_preserve_prefix_tail_and_appends() {
    let root = tempfile::tempdir().unwrap();
    let vault = Vault::create(root.path(), "password").unwrap();
    let mut outputs = Vec::new();
    for (path, length) in [("one-unit", 256 * 1024), ("with-prefix", 512 * 1024 + 123)] {
        vault
            .set_write_options(VaultWriteOptions {
                chunking: ChunkingStrategy::Fixed {
                    chunk_size_bytes: 256 * 1024,
                },
                ..VaultWriteOptions::default()
            })
            .unwrap();
        let mut expected: Vec<u8> = (0..length).map(|index| (index % 251) as u8).collect();
        vault.write_file(path, &expected).unwrap();
        vault.flush_pending_records().unwrap();
        vault
            .set_write_options(VaultWriteOptions::default())
            .unwrap();

        // Nonzero overwrites can touch either the final prefix or the resumed tail.
        for offset in [10, length - 10] {
            let version = vault.head(path).unwrap().version;
            let file = vault.open_file_handle(path).unwrap();
            file.write_range(offset as u64, b"PATCH").unwrap();
            assert_eq!(vault.head(path).unwrap().version, version);
            file.flush().unwrap();
            file.release().unwrap();
            expected[offset..offset + 5].copy_from_slice(b"PATCH");
            assert_eq!(vault.read_file(path).unwrap(), expected);
        }

        // Reads can seal a private stream before a patch changes its old prefix
        // or tail. Reuse the description again after flush resets its layout.
        let file = vault.open_file_handle(path).unwrap();
        for _ in 0..2 {
            let old_length = expected.len();
            file.write_range(old_length as u64, b"appended").unwrap();
            expected.extend_from_slice(b"appended");
            let mut private_bytes = Vec::new();
            file.read_to_writer(&mut private_bytes).unwrap();
            assert_eq!(private_bytes, expected);
            file.write_range(20, b"HEAD").unwrap();
            file.write_range((old_length - 5) as u64, b"TAIL").unwrap();
            file.flush().unwrap();
            expected[20..24].copy_from_slice(b"HEAD");
            expected[old_length - 5..old_length - 1].copy_from_slice(b"TAIL");
            assert_eq!(vault.read_file(path).unwrap(), expected);
        }
        file.release().unwrap();
        outputs.push((path, expected));
    }
    assert_eq!(vault.fsck(true).unwrap().staged_reference_count, 0);
    vault.close().unwrap();
    let reopened = Vault::open(root.path(), "password").unwrap();
    for (path, expected) in outputs {
        assert_eq!(reopened.read_file(path).unwrap(), expected);
    }
}

#[test]
fn f7_regression_fragmented_handle_append_compacts_only_default_growth() {
    let root = tempfile::tempdir().unwrap();
    let vault = Vault::create(root.path(), "password").unwrap();
    let original: Vec<u8> = (0..512 * 1024).map(|index| (index % 251) as u8).collect();
    for explicit_small_units in [false, true] {
        let path = if explicit_small_units {
            "explicit"
        } else {
            "default"
        };
        vault
            .set_write_options(VaultWriteOptions {
                chunking: ChunkingStrategy::Fixed {
                    chunk_size_bytes: 1024,
                },
                ..VaultWriteOptions::default()
            })
            .unwrap();
        vault.write_file(path, &original).unwrap();
        vault.flush_pending_records().unwrap();
        assert_eq!(vault.content_units(path).unwrap().len(), 512);
        let version = vault.head(path).unwrap().version;
        let mut options = VaultWriteOptions {
            content_max_units: 95,
            ..VaultWriteOptions::default()
        };
        if explicit_small_units {
            options.storage.mutation_unit_size_bytes = 1024;
        }
        vault.set_write_options(options).unwrap();
        let file = vault.open_file_handle(path).unwrap();
        file.write_range(original.len() as u64, b"appended")
            .unwrap();
        let result = file.flush();
        if explicit_small_units {
            assert!(matches!(
                result,
                Err(cipherfs::core::Error::InvalidConfig(_))
            ));
            assert_eq!(vault.head(path).unwrap().version, version);
            assert_eq!(vault.read_file(path).unwrap(), original);
        } else {
            result.unwrap();
            file.release().unwrap();
            let mut expected = original.clone();
            expected.extend_from_slice(b"appended");
            assert_eq!(vault.read_file(path).unwrap(), expected);
            assert_eq!(vault.content_units(path).unwrap().len(), 1);
        }
        drop(file);
        assert_eq!(vault.fsck(true).unwrap().staged_reference_count, 0);
    }
    vault.close().unwrap();
    let reopened = Vault::open(root.path(), "password").unwrap();
    let mut expected = original.clone();
    expected.extend_from_slice(b"appended");
    assert_eq!(reopened.read_file("default").unwrap(), expected);
    assert_eq!(reopened.read_file("explicit").unwrap(), original);
}

#[test]
fn reopening_a_short_tail_for_one_byte_appends_keeps_manifest_compact() {
    let root = tempfile::tempdir().unwrap();
    let vault = Vault::create(root.path(), "password").unwrap();
    let mut expected = vec![0x5a; 256 * 1024];
    vault.write_file("body", &expected).unwrap();
    vault.flush_pending_records().unwrap();
    vault
        .set_write_options(VaultWriteOptions {
            content_max_units: 84,
            ..VaultWriteOptions::default()
        })
        .unwrap();
    for index in 0..100 {
        let file = vault.open_file_handle("body").unwrap();
        file.write_range(expected.len() as u64, &[index as u8])
            .unwrap();
        file.flush().unwrap();
        file.release().unwrap();
        expected.push(index as u8);
    }
    assert_eq!(vault.read_file("body").unwrap(), expected);
    assert!(vault.content_units("body").unwrap().len() <= 2);
    vault.close().unwrap();
    let reopened = Vault::open(root.path(), "password").unwrap();
    assert_eq!(reopened.read_file("body").unwrap(), expected);
}

#[test]
fn dirty_handle_reads_own_bytes_without_publishing_to_another_open() {
    let root = tempfile::tempdir().unwrap();
    let vault = Vault::create(root.path(), "password").unwrap();
    vault.write_file("body", b"before").unwrap();
    vault.flush_pending_records().unwrap();
    let original_version = vault.head("body").unwrap().version;
    let writer = vault.open_file_handle("body").unwrap();
    let same_description = writer.clone();
    let independent = vault.open_file_handle("body").unwrap();
    assert!(writer.is_same_inode(&independent));

    writer.write_range(0, b"after!").unwrap();
    let mut own = Vec::new();
    writer.read_to_writer(&mut own).unwrap();
    assert_eq!(own, b"after!");
    let mut cloned = Vec::new();
    same_description.read_to_writer(&mut cloned).unwrap();
    assert_eq!(cloned, b"after!");

    let mut other = Vec::new();
    independent.read_to_writer(&mut other).unwrap();
    assert_eq!(other, b"before");
    assert_eq!(vault.read_file("body").unwrap(), b"before");
    assert_eq!(vault.head("body").unwrap().version, original_version);
    writer.flush().unwrap();
    assert_eq!(vault.read_file("body").unwrap(), b"after!");
    other.clear();
    independent.read_to_writer(&mut other).unwrap();
    assert_eq!(other, b"after!");
    assert_eq!(vault.file_history("body").unwrap().len(), 2);
}

#[test]
fn creating_and_filling_a_description_publishes_one_version() {
    let root = tempfile::tempdir().unwrap();
    let vault = Vault::create(root.path(), "password").unwrap();
    let file = vault
        .open_file_handle_with_options("created", true, true, true)
        .unwrap();
    file.write_range(0, b"one complete body").unwrap();
    file.release().unwrap();
    assert_eq!(vault.file_history("created").unwrap().len(), 1);
    assert_eq!(vault.read_file("created").unwrap(), b"one complete body");
    assert_eq!(
        vault.get_file_info("created").unwrap().file,
        file.info().unwrap().file
    );
}

#[test]
fn independent_dirty_ranges_merge_at_the_publication_barrier() {
    let root = tempfile::tempdir().unwrap();
    let vault = Vault::create(root.path(), "password").unwrap();
    vault.write_file("body", b"0123456789").unwrap();
    let first = vault.open_file_handle("body").unwrap();
    let second = vault.open_file_handle("body").unwrap();
    first.write_range(0, b"AA").unwrap();
    second.write_range(8, b"BB").unwrap();
    first.flush().unwrap();
    second.flush().unwrap();
    assert_eq!(vault.read_file("body").unwrap(), b"AA234567BB");
}

#[test]
fn last_description_drop_is_a_release_barrier() {
    let root = tempfile::tempdir().unwrap();
    let vault = Vault::create(root.path(), "password").unwrap();
    let file = vault
        .open_file_handle_with_options("body", true, true, true)
        .unwrap();
    let clone = file.clone();
    file.write_range(0, b"released body").unwrap();
    drop(file);
    assert!(!vault.exists("body").unwrap());
    drop(clone);
    assert_eq!(vault.read_file("body").unwrap(), b"released body");
    assert_eq!(vault.file_history("body").unwrap().len(), 1);
}

#[test]
fn releasing_an_independent_clean_open_cannot_publish_the_creators_dirty_body() {
    let root = tempfile::tempdir().unwrap();
    let vault = Vault::create(root.path(), "password").unwrap();
    let writer = vault
        .open_file_handle_with_options("body", true, true, true)
        .unwrap();
    writer.write_range(0, b"creator body").unwrap();
    let reader = vault.open_file_handle("body").unwrap();
    reader.release().unwrap();
    drop(reader);
    assert!(!vault.exists("body").unwrap());
    writer.flush().unwrap();
    assert_eq!(vault.file_history("body").unwrap().len(), 1);
    assert_eq!(vault.read_file("body").unwrap(), b"creator body");
}
