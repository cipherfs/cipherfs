#[path = "../sync/support/configured_store.rs"]
mod configured_store;
use configured_store::configure_test_store;

use cipherfs::core::{
    Vault, VaultWriteOptions,
    chunking::ChunkingStrategy,
    index::{MAX_UNIT_PLAINTEXT_BYTES, PACKED_UNIT_OVERHEAD_BYTES},
};
use cipherfs::sync::{DirectoryObjectStore, VaultSyncEngine};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type FileSnapshot = BTreeMap<PathBuf, (u64, SystemTime, blake3::Hash)>;

fn snapshot_files(root: &Path, excluded: Option<&Path>) -> std::io::Result<FileSnapshot> {
    let mut files = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let path = entry.path();
            if excluded == Some(path.as_path()) {
                continue;
            }
            let metadata = entry.metadata()?;
            if metadata.is_dir() {
                pending.push(path);
            } else if metadata.is_file() {
                let mut hasher = blake3::Hasher::new();
                hasher.update_reader(fs::File::open(&path)?)?;
                files.insert(
                    path,
                    (metadata.len(), metadata.modified()?, hasher.finalize()),
                );
            }
        }
    }
    Ok(files)
}

#[test]
fn r1_1_moves_publish_paths_without_rewriting_content() -> TestResult {
    let root = tempfile::tempdir()?;
    let vault_path = root.path().join("vault");
    let store_path = root.path().join("store");
    fs::create_dir(&store_path)?;
    let vault = Vault::create(&vault_path, "pw")?;
    let unit_bytes = MAX_UNIT_PLAINTEXT_BYTES as usize;
    vault.set_write_options(VaultWriteOptions {
        chunking: ChunkingStrategy::Fixed {
            chunk_size_bytes: unit_bytes,
        },
        ..VaultWriteOptions::default()
    })?;
    let store = DirectoryObjectStore::open(&store_path, Default::default())?;
    let sync = || {
        configure_test_store(&vault, &store, false)?;
        VaultSyncEngine::new(&vault, &store)
            .with_publication_barrier(true)
            .synchronize()
    };

    vault.create_directory("from")?;
    vault.create_directory("moved")?;
    vault.create_directory("batch")?;
    // Incompressible and different in every unit, so each unit keeps its
    // full stored length.
    let mut body = vec![0; 4 * unit_bytes];
    blake3::Hasher::new()
        .update(b"move_content")
        .finalize_xof()
        .fill(&mut body);
    vault.write_file("from/large", &body)?;
    vault.write_file("sibling", b"second file in the batch")?;
    assert_eq!(sync()?.waiting_for_content_segments, 0);

    let storage_path = vault_path.join("storage");
    // The move writes signed path versions to the local index log.
    let index_path = storage_path.join("i");
    let packs_path = store_path.join("p");
    let storage = snapshot_files(&storage_path, Some(&index_path))?;
    let packs = snapshot_files(&packs_path, None)?;
    assert!(!storage.is_empty());
    assert!(!packs.is_empty());
    let units = vault.content_units("from/large")?;
    let sibling_units = vault.content_units("sibling")?;
    assert_eq!(units.len(), 4);
    let locators = vault.known_pack_locators()?;
    for hash in &units {
        assert!(
            locators
                .iter()
                .flat_map(|locator| locator.unit_ranges())
                .any(|(unit_hash, _, length)| &unit_hash == hash
                    && length == u64::from(MAX_UNIT_PLAINTEXT_BYTES + PACKED_UNIT_OVERHEAD_BYTES))
        );
    }
    let before = vault.plaintext_unit_cache_stats()?;
    assert_eq!(before.entry_count, 0);
    assert_eq!(vault.read_range("from/large", 8, 16)?, &body[8..24]);
    assert_eq!(vault.read_range("from/large", 24, 16)?, &body[24..40]);
    let after = vault.plaintext_unit_cache_stats()?;
    assert_eq!(after.miss_count - before.miss_count, 1);
    assert_eq!(after.hit_count - before.hit_count, 1);
    assert_eq!(after.used_bytes, u64::from(MAX_UNIT_PLAINTEXT_BYTES));
    let original = vault.current_path_version("from/large")?;
    let file_id = vault.version_info(&original)?.file;

    let check_move = |from: &str, to: &str| -> TestResult {
        let report = sync()?;
        assert!(report.uploaded_segments > 0, "publishing move to {to}");
        assert_eq!(report.uploaded_packs, 0, "moving {from} to {to}");
        assert!(!vault.exists(from)?);
        assert_eq!(vault.content_units(to)?, units);
        assert_eq!(
            vault.read_range(to, 4 * unit_bytes as u64 - 16, 16)?,
            &body[4 * unit_bytes - 16..]
        );
        assert_eq!(
            vault.version_info(&vault.current_path_version(to)?)?.file,
            file_id
        );
        assert_eq!(
            snapshot_files(&storage_path, Some(&index_path))?,
            storage,
            "local storage after moving to {to}"
        );
        assert_eq!(
            snapshot_files(&packs_path, None)?,
            packs,
            "store packs after moving to {to}"
        );
        Ok(())
    };

    vault.move_file("from/large", "moved/large")?;
    check_move("from/large", "moved/large")?;
    vault.rename_directory("moved", "renamed", false)?;
    check_move("moved/large", "renamed/large")?;
    assert_eq!(
        vault.move_files_batch(&[
            ("renamed/large", "batch/large"),
            ("sibling", "batch/sibling")
        ])?,
        2
    );
    check_move("renamed/large", "batch/large")?;
    assert!(!vault.exists("sibling")?);
    assert_eq!(vault.content_units("batch/sibling")?, sibling_units);
    Ok(())
}
