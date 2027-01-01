//! Public metadata publication work at increasing volume counts.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#![allow(clippy::unwrap_used)]
use cipherfs::core::{Vault, storage::VolumeConfig};
use cipherfs::sync::{
    DirectoryObjectStore, Fetch, ObjectName, ObjectStore, ObjectStoreLimits, PutResult, volumes,
};

#[test]
fn metadata_publication_measures_all_volume_durability_work() {
    for count in [2, 4, 10] {
        let root = tempfile::tempdir().unwrap();
        let vault = Vault::create(root.path().join("vault"), "public-fixture").unwrap();
        let paths: Vec<_> = (0..count)
            .map(|n| root.path().join(format!("volume-{n}")))
            .collect();
        for path in &paths {
            std::fs::create_dir(path).unwrap();
        }
        let config = volumes::add_volume_store(
            &vault,
            paths.iter().cloned().map(VolumeConfig::new).collect(),
            1,
            cipherfs::core::ObjectNameEncoding::CURRENT,
        )
        .unwrap();
        let group = volumes::VolumeGroupStore::open(&config.location).unwrap();
        let before = volumes::performance_snapshot();
        let mut elapsed_us = Vec::new();
        let payload = vec![0x5au8; 32768];
        let mut names = Vec::new();
        for seq in 1000..1012 {
            let name = ObjectName::Segment {
                device: vault.device_id().unwrap(),
                seq,
                hash: *blake3::hash(&payload).as_bytes(),
                len: payload.len() as u64,
            };
            let started = std::time::Instant::now();
            group.put(&name, &mut payload.as_slice()).unwrap();
            elapsed_us.push(started.elapsed().as_micros() as u64);
            names.push(name);
        }
        let after = volumes::performance_snapshot();
        let mut metadata_elapsed_us = 0;
        let mut fsync_count = 0;
        for row in after.volumes.iter().filter(|row| row.store_id == config.id) {
            let old = before
                .volumes
                .iter()
                .find(|old| old.observation_id == row.observation_id)
                .unwrap();
            assert_eq!(
                row.metadata_write.completed_count - old.metadata_write.completed_count,
                12
            );
            assert_eq!(
                row.metadata_write.failed_count - old.metadata_write.failed_count,
                0
            );
            assert_eq!(
                row.metadata_write.processed_length_bytes
                    - old.metadata_write.processed_length_bytes,
                12 * payload.len() as u64
            );
            assert_eq!(row.fsync.completed_count - old.fsync.completed_count, 24);
            metadata_elapsed_us += row.metadata_write.elapsed_us - old.metadata_write.elapsed_us;
            fsync_count += row.fsync.completed_count - old.fsync.completed_count;
        }
        assert_eq!(
            after
                .volumes
                .iter()
                .filter(|row| row.store_id == config.id)
                .count(),
            count
        );
        for path in &paths {
            let directory = DirectoryObjectStore::open(path, ObjectStoreLimits::default()).unwrap();
            for name in &names {
                assert!(
                    matches!(directory.get(name).unwrap(), Fetch::Found(bytes) if bytes == payload)
                );
            }
        }
        elapsed_us.sort_unstable();
        println!(
            "{}",
            serde_json::json!({
                "scenario": "public_metadata_publication_cost",
                "volumes_count": count, "samples_count": elapsed_us.len(),
                "payload_length_bytes": payload.len(), "metadata_writes_count": count * 12,
                "fsync_count": fsync_count, "put_p50_us": elapsed_us[6],
                "put_max_us": elapsed_us[11], "sum_volume_metadata_write_elapsed_us": metadata_elapsed_us,
                "all_volumes_readback_passed": true,
                "scope": "Local fixture directories share a filesystem; timing is diagnostic, not a production latency or disk-capacity claim"
            })
        );
        vault.close().unwrap();
    }
}

fn two_volume_fixture() -> (
    tempfile::TempDir,
    Vault,
    volumes::VolumeGroupStore,
    Vec<std::path::PathBuf>,
) {
    let root = tempfile::tempdir().unwrap();
    let vault = Vault::create(root.path().join("vault"), "public-fixture").unwrap();
    let paths: Vec<_> = (0..2)
        .map(|n| root.path().join(format!("volume-{n}")))
        .collect();
    for path in &paths {
        std::fs::create_dir(path).unwrap();
    }
    let config = volumes::add_volume_store(
        &vault,
        paths.iter().cloned().map(VolumeConfig::new).collect(),
        1,
        cipherfs::core::ObjectNameEncoding::CURRENT,
    )
    .unwrap();
    let group = volumes::VolumeGroupStore::open(&config.location).unwrap();
    (root, vault, group, paths)
}

#[test]
fn cancellation_during_staging_publishes_on_no_volume() {
    let (_root, vault, group, paths) = two_volume_fixture();
    let bytes = b"public cancellation fixture";
    let name = ObjectName::Segment {
        device: vault.device_id().unwrap(),
        seq: 1000,
        hash: *blake3::hash(bytes).as_bytes(),
        len: bytes.len() as u64,
    };
    struct CancelRead<'a> {
        group: &'a volumes::VolumeGroupStore,
        body: std::io::Cursor<&'a [u8]>,
    }
    impl std::io::Read for CancelRead<'_> {
        fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
            self.group.cancel_pending();
            std::io::Read::read(&mut self.body, output)
        }
    }
    let mut payload = CancelRead {
        group: &group,
        body: std::io::Cursor::new(bytes.as_slice()),
    };
    assert!(group.put(&name, &mut payload).is_err());
    for path in paths {
        let directory = DirectoryObjectStore::open(path, ObjectStoreLimits::default()).unwrap();
        assert!(matches!(directory.get(&name).unwrap(), Fetch::NotArrived));
    }
    vault.close().unwrap();
}

#[test]
fn member_failure_is_not_success_and_an_explicit_retry_completes_missing_metadata() {
    let (_root, vault, group, paths) = two_volume_fixture();
    let bytes = b"public partial publication fixture";
    let name = ObjectName::Segment {
        device: vault.device_id().unwrap(),
        seq: 1000,
        hash: *blake3::hash(bytes).as_bytes(),
        len: bytes.len() as u64,
    };
    let first = DirectoryObjectStore::open(&paths[0], ObjectStoreLimits::default()).unwrap();
    first.put(&name, &mut bytes.as_slice()).unwrap();
    let destination = paths[1].join(name.to_string());
    let obstruction = destination.parent().unwrap();
    assert_ne!(obstruction, paths[1]);
    std::fs::create_dir_all(obstruction.parent().unwrap()).unwrap();
    let saved_parent = paths[1].join("saved-public-parent");
    let parent_existed = obstruction.exists();
    if parent_existed {
        std::fs::rename(obstruction, &saved_parent).unwrap();
    }
    std::fs::write(obstruction, b"public fixture obstruction").unwrap();
    assert!(group.put(&name, &mut bytes.as_slice()).is_err());
    assert!(matches!(first.get(&name).unwrap(), Fetch::Found(value) if value == bytes));
    std::fs::remove_file(obstruction).unwrap();
    if parent_existed {
        std::fs::rename(&saved_parent, obstruction).unwrap();
    }
    assert_eq!(
        group.put(&name, &mut bytes.as_slice()).unwrap(),
        PutResult::Created
    );
    assert_eq!(
        group.put(&name, &mut bytes.as_slice()).unwrap(),
        PutResult::AlreadyPresent
    );
    for path in paths {
        let directory = DirectoryObjectStore::open(path, ObjectStoreLimits::default()).unwrap();
        assert!(matches!(directory.get(&name).unwrap(), Fetch::Found(value) if value == bytes));
    }
    vault.close().unwrap();
}
