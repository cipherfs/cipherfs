//! Two-level content manifests: page boundaries, renames and repeated content.

#![allow(clippy::unwrap_used)]

use cipherfs::core::{Vault, VaultWriteOptions, chunking::ChunkingStrategy};

const N: usize = 4096;
const UNIT: usize = 16;

fn body(units: usize) -> Vec<u8> {
    // Every unit differs, so every position is its own unit.
    (0..units)
        .flat_map(|index| {
            let mut unit = [0u8; UNIT];
            unit[..8].copy_from_slice(&(index as u64).to_be_bytes());
            unit
        })
        .collect()
}

fn vault(root: &std::path::Path) -> Vault {
    let vault = Vault::create(root, "password").unwrap();
    vault
        .set_write_options(VaultWriteOptions {
            chunking: ChunkingStrategy::Fixed {
                chunk_size_bytes: UNIT,
            },
            ..VaultWriteOptions::default()
        })
        .unwrap();
    vault
}

fn segment_bytes(vault: &Vault) -> Vec<usize> {
    vault
        .export_segments_since(&[])
        .unwrap()
        .into_iter()
        .map(|(_, bytes)| bytes.len())
        .collect()
}

#[test]
fn files_of_n_and_n_plus_one_units_write_range_read_and_reopen() {
    let root = tempfile::tempdir().unwrap();
    let vault = vault(root.path());
    for units in [N, N + 1, 2 * N + 3] {
        let path = format!("file-{units}");
        let content = body(units);
        vault.write_file(&path, &content).unwrap();
        vault.flush_pending_records().unwrap();
        assert_eq!(vault.content_units(&path).unwrap().len(), units);
        assert_eq!(vault.read_file(&path).unwrap(), content);
        // A range across the first page boundary.
        let start = (N * UNIT - 8).min(content.len() - 16) as u64;
        assert_eq!(
            vault.read_range(&path, start, 16).unwrap(),
            content[start as usize..start as usize + 16]
        );
    }
    vault.close().unwrap();
    let vault = Vault::open(root.path(), "password").unwrap();
    for units in [N, N + 1, 2 * N + 3] {
        assert_eq!(
            vault.read_file(&format!("file-{units}")).unwrap(),
            body(units)
        );
    }
    let report = vault.fsck(true).unwrap();
    assert_eq!(report.staged_reference_count, 0);
}

#[test]
fn renaming_a_multi_page_file_writes_a_record_the_size_of_a_small_rename() {
    let root = tempfile::tempdir().unwrap();
    let vault = vault(root.path());
    vault.write_file("large", &body(N + 1)).unwrap();
    vault.write_file("small", &body(2)).unwrap();
    vault.flush_pending_records().unwrap();

    let before = segment_bytes(&vault).len();
    vault.move_file("large", "large-renamed").unwrap();
    vault.flush_pending_records().unwrap();
    let large = segment_bytes(&vault);
    assert_eq!(large.len(), before + 1);
    vault.move_file("small", "small-renamed").unwrap();
    vault.flush_pending_records().unwrap();
    let small = segment_bytes(&vault);
    assert_eq!(small.len(), before + 2);

    // Both renames carry one digest reference and no pages; the names differ
    // by four bytes.
    let (large, small) = (large[before], small[before + 1]);
    assert!(large.abs_diff(small) <= 8, "large={large} small={small}");
    assert_eq!(vault.read_file("large-renamed").unwrap(), body(N + 1));
}

#[test]
fn the_same_content_at_another_path_publishes_no_new_pages() {
    let root = tempfile::tempdir().unwrap();
    let vault = vault(root.path());
    let content = body(N + 1);
    vault.write_file("first", &content).unwrap();
    vault.flush_pending_records().unwrap();
    let first: usize = segment_bytes(&vault).iter().sum();
    vault.write_file("second", &content).unwrap();
    vault.flush_pending_records().unwrap();
    let second: usize = segment_bytes(&vault).iter().sum();
    // Pages alone would be about 180 KiB.
    assert!(second - first < 4096, "added={}", second - first);
    assert_eq!(vault.read_file("second").unwrap(), content);
    assert_eq!(
        vault.content_units("first").unwrap(),
        vault.content_units("second").unwrap()
    );
}
