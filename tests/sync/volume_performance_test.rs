//! Actual multi-volume file I/O attribution, independent of process-wide noise.
#![allow(clippy::unwrap_used)]
use cipherfs::core::{Vault, storage::VolumeConfig};
use cipherfs::sync::{
    DirectoryObjectStore, Fetch, ObjectName, ObjectStore, ObjectStoreLimits, volumes,
};
use std::io::Write;

#[test]
fn separate_volumes_reopen_without_reset_and_count_partial_io_without_payloads() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap();
    let vault = Vault::create(path.join("vault"), "PRIVATE_PASSWORD_CANARY").unwrap();
    let paths: Vec<_> = (0..2)
        // Short enough for the Windows store-root budget below the temporary folder.
        .map(|n| path.join(format!("VOLUME_CANARY-{n}")))
        .collect();
    for path in &paths {
        std::fs::create_dir(path).unwrap();
    }
    let config = volumes::add_volume_store(
        &vault,
        paths
            .iter()
            .cloned()
            .map(|path| {
                let volume = VolumeConfig::new(path);
                cipherfs::sync::volumes::set_volume_capacity_for_testing(
                    &volume.path,
                    Some(64 * 1024 * 1024),
                )
                .unwrap();
                volume
            })
            .collect(),
        1,
        cipherfs::core::ObjectNameEncoding::CURRENT,
    )
    .unwrap();
    // Open through the real group so its physical directories acquire recorders.
    let group = volumes::VolumeGroupStore::open(&config.location).unwrap();
    let before = volumes::performance_snapshot();
    let bytes = b"PRIVATE_BODY_CANARY";
    let name = ObjectName::Segment {
        device: vault.device_id().unwrap(),
        seq: 999,
        hash: *blake3::hash(bytes).as_bytes(),
        len: bytes.len() as u64,
    };
    group.put(&name, &mut bytes.as_slice()).unwrap();
    let written = volumes::performance_snapshot();
    let rows: Vec<_> = written
        .volumes
        .iter()
        .filter(|row| row.store_id == config.id)
        .collect();
    assert_eq!(rows.len(), 2);
    for row in &rows {
        let initial = before
            .volumes
            .iter()
            .find(|old| old.observation_id == row.observation_id)
            .unwrap();
        assert_eq!(
            row.metadata_write.processed_length_bytes
                - initial.metadata_write.processed_length_bytes,
            bytes.len() as u64
        );
        assert_eq!(
            row.metadata_write.completed_count - initial.metadata_write.completed_count,
            1
        );
        assert_eq!(row.fsync.completed_count - initial.fsync.completed_count, 2);
        assert_eq!(row.content_write.processed_length_bytes, 0);
    }
    assert_eq!(rows[0].filesystem_device_id, rows[1].filesystem_device_id);
    // A normal group reopen shares the cumulative per-volume recorders.
    drop(group);
    let group = volumes::VolumeGroupStore::open(&config.location).unwrap();
    // Prime the online-volume cache before measuring the object read. The
    // first operation also reads volume descriptors to check the topology.
    group.list("", None, 1).unwrap();
    let reopened = volumes::performance_snapshot();
    for row in reopened
        .volumes
        .iter()
        .filter(|row| row.store_id == config.id)
    {
        let old = written
            .volumes
            .iter()
            .find(|old| old.observation_id == row.observation_id)
            .unwrap();
        assert_eq!(
            row.metadata_write.processed_length_bytes,
            old.metadata_write.processed_length_bytes
        );
    }
    assert!(matches!(group.get(&name).unwrap(),Fetch::Found(value) if value==bytes));
    let read = volumes::performance_snapshot();
    assert_eq!(
        read.volumes
            .iter()
            .filter(|row| row.store_id == config.id)
            .count(),
        2
    );
    let total_read: u64 = read
        .volumes
        .iter()
        .filter(|row| row.store_id == config.id)
        .map(|row| {
            let old = reopened
                .volumes
                .iter()
                .find(|old| old.observation_id == row.observation_id)
                .unwrap();
            row.metadata_read.processed_length_bytes - old.metadata_read.processed_length_bytes
        })
        .sum();
    assert_eq!(total_read, bytes.len() as u64);

    struct FailingWriter;
    impl Write for FailingWriter {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("public output failure"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    assert!(group.get_to_writer(&name, &mut FailingWriter).is_err());
    let output_failed = volumes::performance_snapshot();
    assert_eq!(
        output_failed
            .volumes
            .iter()
            .filter(|row| row.store_id == config.id)
            .map(|row| row.metadata_read.failed_count)
            .sum::<u64>(),
        0,
        "a downstream output error must not be reported as disk read failure"
    );
    // A real filesystem read error belongs to this volume's backend stage.
    let object = paths[0].join(name.to_string());
    let held = paths[0].join("saved-public-object");
    std::fs::rename(&object, &held).unwrap();
    std::fs::create_dir(&object).unwrap();
    assert!(group.get(&name).is_err());
    std::fs::remove_dir(&object).unwrap();
    std::fs::rename(&held, &object).unwrap();
    let failed = volumes::performance_snapshot();
    assert_eq!(
        failed
            .volumes
            .iter()
            .filter(|row| row.store_id == config.id)
            .map(|row| row.metadata_read.failed_count)
            .sum::<u64>(),
        1
    );
    assert_eq!(
        failed
            .volumes
            .iter()
            .filter(|row| row.store_id == config.id)
            .map(|row| row.metadata_read.in_flight_count)
            .sum::<u64>(),
        0
    );
    vault
        .write_file("PRIVATE_FILE_CANARY", b"another public body")
        .unwrap();
    let report = cipherfs::sync::VaultSyncEngine::new(&vault, &group)
        .synchronize()
        .unwrap();
    assert!(report.uploaded_packs > 0);
    let content = volumes::performance_snapshot();
    assert_eq!(
        content
            .volumes
            .iter()
            .filter(|row| row.store_id == config.id && row.content_write.processed_length_bytes > 0)
            .count(),
        1
    );
    // Plain directory readers are not accidentally attributed to every volume.
    for path in &paths {
        let directory = DirectoryObjectStore::open(path, ObjectStoreLimits::default()).unwrap();
        assert!(matches!(directory.get(&name).unwrap(), Fetch::Found(_)));
    }
    for (index, path) in paths.iter().enumerate() {
        std::fs::rename(path, root.path().join(format!("absent-{index}"))).unwrap();
    }
    // Polling succeeds even when every registered business root is absent.
    let json = serde_json::to_string(&volumes::performance_snapshot()).unwrap();
    assert!(!json.contains("CANARY"));
    vault.close().unwrap();
}
