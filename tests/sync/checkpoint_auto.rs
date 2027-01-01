//! Ordinary synchronization publishes native checkpoints without being asked.
#![allow(clippy::print_stdout)] // The scratch measurement is captured in the test log.

#[path = "support/configured_store.rs"]
mod configured_store;
use configured_store::configure_test_store;

use cipherfs::core::Vault;
use cipherfs::sync::{
    DirectoryObjectStore, ObjectStore, ObjectStoreLimits, StoreMaintenanceOptions, VaultSyncEngine,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn manifests(store: &dyn ObjectStore) -> Result<usize, Box<dyn std::error::Error>> {
    Ok(store.list("c/", None, 1000)?.entries.len())
}

fn write_segments(vault: &Vault, label: &str, count: usize) -> TestResult {
    for number in 0..count {
        vault.write_file(&format!("{label}-{number}"), b"checkpoint input")?;
        vault.flush_pending_records()?;
    }
    Ok(())
}

fn engine<'a>(
    vault: &'a Vault,
    store: &'a dyn ObjectStore,
    min_new_segments: u64,
) -> VaultSyncEngine<'a> {
    engine_with_grace(vault, store, min_new_segments, 7 * 24 * 60 * 60 * 1000)
}

#[allow(clippy::expect_used)]
fn engine_with_grace<'a>(
    vault: &'a Vault,
    store: &'a dyn ObjectStore,
    min_new_segments: u64,
    grace_ms: u64,
) -> VaultSyncEngine<'a> {
    configure_test_store(&vault, store, false).expect("configure store");
    VaultSyncEngine::new(vault, store).with_maintenance_options(StoreMaintenanceOptions {
        checkpoint_min_new_segments_count: min_new_segments,
        checkpoint_min_interval_ms: 0,
        checkpoint_prune_grace_ms: grace_ms,
        ..Default::default()
    })
}

fn synchronize_until_published(
    vault: &Vault,
    store: &dyn ObjectStore,
    min_new_segments: u64,
) -> TestResult {
    for round in 0..64 {
        if engine(vault, store, min_new_segments)
            .synchronize()?
            .checkpoint_published
        {
            return Ok(());
        }
        assert!(round < 63, "no checkpoint was published");
    }
    Ok(())
}

fn synchronize_until_published_with_grace(
    vault: &Vault,
    store: &dyn ObjectStore,
    min_new_segments: u64,
    grace_ms: u64,
) -> TestResult {
    for round in 0..64 {
        if engine_with_grace(vault, store, min_new_segments, grace_ms)
            .synchronize()?
            .checkpoint_published
        {
            return Ok(());
        }
        assert!(round < 63, "no checkpoint was published");
    }
    Ok(())
}

#[test]
fn automatic_cleanup_keeps_checkpoints_without_an_admitted_head() -> TestResult {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("vault"), "pw")?;
    std::fs::create_dir(root.path().join("store"))?;
    let store =
        DirectoryObjectStore::open(root.path().join("store"), ObjectStoreLimits::default())?;

    write_segments(&vault, "first", 6)?;
    synchronize_until_published_with_grace(&vault, &store, 4, 0)?;
    assert_eq!(manifests(&store)?, 1);
    let first_data_count = store.list("k/", None, 1000)?.entries.len();
    assert!(first_data_count > 0);

    write_segments(&vault, "second", 6)?;
    synchronize_until_published_with_grace(&vault, &store, 4, 0)?;

    assert_eq!(manifests(&store)?, 2);
    assert!(store.list("k/", None, 1000)?.entries.len() >= first_data_count);
    Ok(())
}

#[test]
fn checkpoints_follow_new_segments_and_idle_rounds_publish_nothing() -> TestResult {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("vault"), "pw")?;
    std::fs::create_dir(root.path().join("store"))?;
    let store =
        DirectoryObjectStore::open(root.path().join("store"), ObjectStoreLimits::default())?;
    write_segments(&vault, "first", 6)?;
    synchronize_until_published(&vault, &store, 4)?;
    assert_eq!(manifests(&store)?, 1);
    let objects = store.list("k/", None, 1000)?.entries.len();
    assert!(objects > 0);
    // Nothing new: later rounds put no checkpoint object.
    for _ in 0..4 {
        assert!(
            !engine(&vault, &store, 4)
                .synchronize()?
                .checkpoint_published
        );
    }
    assert_eq!(manifests(&store)?, 1);
    assert_eq!(store.list("k/", None, 1000)?.entries.len(), objects);
    // Fewer new segments than the threshold stay unpublished.
    write_segments(&vault, "few", 1)?;
    for _ in 0..4 {
        assert!(
            !engine(&vault, &store, 4)
                .synchronize()?
                .checkpoint_published
        );
    }
    assert_eq!(manifests(&store)?, 1);
    write_segments(&vault, "second", 6)?;
    synchronize_until_published(&vault, &store, 4)?;
    assert_eq!(manifests(&store)?, 2);
    Ok(())
}

#[test]
fn scratch_store_records_checkpoint_object_sizes_before_and_after_pruning() -> TestResult {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("vault"), "pw")?;
    std::fs::create_dir(root.path().join("store"))?;
    let store =
        DirectoryObjectStore::open(root.path().join("store"), ObjectStoreLimits::default())?;
    write_segments(&vault, "first", 6)?;
    synchronize_until_published(&vault, &store, 4)?;
    let after_first = cipherfs::sync::object_statistics::store_objects(&store)?;
    write_segments(&vault, "second", 6)?;
    synchronize_until_published(&vault, &store, 4)?;
    let before = cipherfs::sync::object_statistics::store_objects(&store)?;
    let sizes = |prefix: &str| -> Result<Vec<u64>, Box<dyn std::error::Error>> {
        let mut result = Vec::new();
        let mut cursor = None;
        loop {
            let page = store.list(prefix, cursor.as_deref(), 1000)?;
            result.extend(page.entries.into_iter().map(|entry| entry.size_bytes));
            match page.next_after {
                Some(next) => cursor = Some(next),
                None => return Ok(result),
            }
        }
    };
    let distribution = |k_sizes: &[u64]| {
        serde_json::json!({
            "below_64KiB": k_sizes.iter().filter(|size| **size < 64 * 1024).count(),
            "below_1MiB": k_sizes.iter().filter(|size| **size < 1024 * 1024).count(),
            "above": k_sizes.iter().filter(|size| **size >= 1024 * 1024).count(),
        })
    };
    let k_sizes_before = sizes("k/")?;
    let prune = cipherfs::sync::prune_checkpoints_with_grace(
        &store,
        &vault,
        true,
        std::time::Duration::ZERO,
    )?;
    let after = cipherfs::sync::object_statistics::store_objects(&store)?;
    let k_sizes_after = sizes("k/")?;
    println!(
        "checkpoint_object_measurement={}",
        serde_json::json!({
            "before": {"c": before["c/"], "k": before["k/"]},
            "after_first_checkpoint": {"c": after_first["c/"], "k": after_first["k/"]},
            "prune": prune,
            "after": {"c": after["c/"], "k": after["k/"]},
            "k_size_distribution": {
                "before": distribution(&k_sizes_before),
                "after": distribution(&k_sizes_after),
            },
        })
    );
    assert_eq!(prune.deleted_manifests_count, 0);
    assert_eq!(prune.deleted_data_objects_count, 0);
    assert_eq!(manifests(&store)?, 2);
    Ok(())
}

#[test]
fn default_threshold_keeps_small_vaults_free_of_checkpoint_objects() -> TestResult {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("vault"), "pw")?;
    std::fs::create_dir(root.path().join("store"))?;
    let store =
        DirectoryObjectStore::open(root.path().join("store"), ObjectStoreLimits::default())?;
    write_segments(&vault, "small", 6)?;
    for _ in 0..4 {
        configure_test_store(&vault, &store, false)?;
        assert!(
            !VaultSyncEngine::new(&vault, &store)
                .synchronize()?
                .checkpoint_published
        );
    }
    assert_eq!(manifests(&store)?, 0);
    assert!(store.list("k/", None, 1000)?.entries.is_empty());
    Ok(())
}
