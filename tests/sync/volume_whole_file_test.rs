//! Whole-file volume placement and immutable pack transfers.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#[path = "support/recovery_originals.rs"]
mod recovery_originals;

use cipherfs::core::{Vault, storage::VolumeConfig};
use cipherfs::sync::{
    DirectoryObjectStore, ObjectStore, ObjectStoreLimits, VaultSyncEngine, open_store_for_vault,
    volumes::add_volume_store,
};
use std::collections::BTreeSet;
type TestResult = Result<(), Box<dyn std::error::Error>>;
#[test]
fn every_version_of_a_file_has_the_same_two_complete_replicas() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path().canonicalize()?;
    let a = Vault::create(root.join("a"), "pw")?;
    let disks = (0..6)
        .map(|i| {
            let path = root.join(format!("disk-{i}"));
            std::fs::create_dir(&path)?;
            let volume = VolumeConfig::new(path);
            cipherfs::sync::volumes::set_volume_capacity_for_testing(
                &volume.path,
                Some(1024 * 1024 * 1024),
            )?;
            Ok(volume)
        })
        .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
    let config = add_volume_store(
        &a,
        disks.clone(),
        2,
        cipherfs::core::ObjectNameEncoding::CURRENT,
    )?;
    let store = open_store_for_vault(&a, &config.location)?;
    a.write_file("file", b"first authenticated version")?;
    VaultSyncEngine::new(&a, store.as_ref()).synchronize()?;
    let first = a.content_units("file")?;
    a.write_file("file", b"second authenticated version")?;
    VaultSyncEngine::new(&a, store.as_ref()).synchronize()?;
    let mut units = first;
    units.extend(a.content_units("file")?);
    let locator = a.pack_locator_index()?;
    let replicas = units
        .iter()
        .map(|unit| {
            let locations = locator.locate(unit)?;
            let mut copies = BTreeSet::new();
            for (i, disk) in disks.iter().enumerate() {
                let directory =
                    DirectoryObjectStore::open(&disk.path, ObjectStoreLimits::default())?;
                if locations.iter().any(|location| {
                    matches!(
                        directory.get(&location.pack),
                        Ok(cipherfs::sync::Fetch::Found(_))
                    )
                }) {
                    copies.insert(i);
                }
            }
            Ok(copies)
        })
        .collect::<TestResultVec>()?;
    assert!(!replicas.is_empty());
    assert_eq!(replicas[0].len(), 2);
    assert!(replicas.iter().all(|copies| *copies == replicas[0]));
    a.fsck(true)?;
    Ok(())
}
type TestResultVec = Result<Vec<BTreeSet<usize>>, Box<dyn std::error::Error>>;

#[test]
fn a_second_file_reuses_shared_units_on_the_same_volume() -> TestResult {
    use cipherfs::core::{VaultWriteOptions, chunking::ChunkingStrategy};
    use cipherfs::sync::{Fetch, volumes::set_volume_capacity_for_testing};

    const UNIT_BYTES: usize = 64 * 1024;
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("vault"), "pw")?;
    vault.set_write_options(VaultWriteOptions {
        chunking: ChunkingStrategy::Fixed {
            chunk_size_bytes: UNIT_BYTES,
        },
        ..Default::default()
    })?;
    let disks = (0..6)
        .map(|i| {
            let path = root.path().join(format!("disk-{i}"));
            std::fs::create_dir(&path)?;
            set_volume_capacity_for_testing(&path, Some(1024 * 1024 * 1024))?;
            Ok(VolumeConfig::new(path))
        })
        .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
    let config = add_volume_store(
        &vault,
        disks.clone(),
        1,
        cipherfs::core::ObjectNameEncoding::CURRENT,
    )?;
    let store = open_store_for_vault(&vault, &config.location)?;
    let mut first = vec![1; 2 * UNIT_BYTES];
    first[UNIT_BYTES..].fill(2);
    vault.write_file("first", &first)?;
    VaultSyncEngine::new(&vault, store.as_ref()).synchronize()?;
    let first_units = vault.content_units("first")?;
    assert_eq!(first_units.len(), 2);
    let locator = vault.pack_locator_index()?;
    let shared = locator.locate(&first_units[0])?;
    assert_eq!(shared.len(), 1);
    let first_pack = shared[0].pack;
    let directories = disks
        .iter()
        .map(|disk| DirectoryObjectStore::open(&disk.path, ObjectStoreLimits::default()))
        .collect::<Result<Vec<_>, _>>()?;
    for (disk, directory) in disks.iter().zip(&directories) {
        if matches!(directory.get(&first_pack)?, Fetch::Found(_)) {
            // Give the other disks a decisive advantage in free space.
            set_volume_capacity_for_testing(&disk.path, Some(256 * 1024 * 1024))?;
        }
    }
    vault.copy_file("first", "second")?;
    let handle = vault.open_file_handle("second")?;
    handle.write_range(UNIT_BYTES as u64, &vec![3; UNIT_BYTES])?;
    handle.flush()?;
    let second_units = vault.content_units("second")?;
    assert_eq!(second_units.len(), 2);
    assert_eq!(second_units[0], first_units[0]);
    assert_ne!(second_units[1], first_units[1]);
    VaultSyncEngine::new(&vault, store.as_ref()).synchronize()?;
    assert_eq!(locator.locate(&first_units[0])?.len(), 1);
    let new = locator.locate(&second_units[1])?;
    assert_eq!(new.len(), 1);
    for directory in &directories {
        assert_eq!(
            matches!(directory.get(&first_pack)?, Fetch::Found(_)),
            matches!(directory.get(&new[0].pack)?, Fetch::Found(_)),
        );
    }
    Ok(())
}

#[path = "support/configured_store.rs"]
mod configured_store;

/// A writer without per-file volumes lets a second file reference a unit of
/// the first. A Full node whose volume store places files on volumes by
/// itself still keeps each file whole on some volume, so one disk alone can
/// export it (requirement 4).
#[test]
fn a_full_node_keeps_each_file_whole_when_another_device_shared_a_unit() -> TestResult {
    use cipherfs::core::{Role, VaultWriteOptions, chunking::ChunkingStrategy};
    use cipherfs::sync::{Fetch, register_store_content_source};
    use configured_store::configure_test_store;
    use std::sync::Arc;

    const UNIT_BYTES: usize = 64 * 1024;
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let writer = Vault::create(root.join("writer"), "pw")?;
    writer.set_write_options(VaultWriteOptions {
        chunking: ChunkingStrategy::Fixed {
            chunk_size_bytes: UNIT_BYTES,
        },
        ..Default::default()
    })?;
    let pending = cipherfs::core::vault::PendingDevice::new("full node")?;
    let bundle = writer.enroll_device(&pending.request()?)?;
    let full = pending.complete(root.join("full"), "pw", &bundle, Default::default())?;
    let plain_path = root.join("plain");
    std::fs::create_dir(&plain_path)?;
    let plain = Arc::new(DirectoryObjectStore::open(
        &plain_path,
        ObjectStoreLimits::default(),
    )?);
    configure_test_store(&writer, plain.as_ref(), false)?;
    let mut first = vec![1; 2 * UNIT_BYTES];
    first[UNIT_BYTES..].fill(2);
    let mut second = vec![1; 2 * UNIT_BYTES];
    second[UNIT_BYTES..].fill(3);
    writer.write_file("first", &first)?;
    writer.write_file("second", &second)?;
    let shared = writer.content_units("first")?[0];
    assert_eq!(writer.content_units("second")?[0], shared);
    for _ in 0..3 {
        writer.flush_pending_records()?;
        writer.flush_remote_pack(true)?;
        VaultSyncEngine::new(&writer, plain.as_ref()).synchronize()?;
    }
    // The writer stored the shared unit once.
    assert_eq!(writer.pack_locator_index()?.locate(&shared)?.len(), 1);

    register_store_content_source(&full, plain.clone())?;
    configure_test_store(&full, plain.as_ref(), false)?;
    full.set_role(Role::Full)?;
    for _ in 0..3 {
        full.flush_pending_records()?;
        VaultSyncEngine::new(&full, plain.as_ref()).synchronize()?;
    }
    assert_eq!(full.read_file("first")?, first);
    assert_eq!(full.read_file("second")?, second);
    let disks = (0..6)
        .map(|i| {
            let path = root.join(format!("disk-{i}"));
            std::fs::create_dir(&path)?;
            cipherfs::sync::volumes::set_volume_capacity_for_testing(
                &path,
                Some(1024 * 1024 * 1024),
            )?;
            Ok(VolumeConfig::new(path))
        })
        .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
    let config = add_volume_store(
        &full,
        disks.clone(),
        1,
        cipherfs::core::ObjectNameEncoding::CURRENT,
    )?;
    let grouped = open_store_for_vault(&full, &config.location)?;
    for _ in 0..3 {
        full.flush_pending_records()?;
        VaultSyncEngine::new(&full, grouped.as_ref()).synchronize()?;
    }
    let directories = disks
        .iter()
        .map(|disk| DirectoryObjectStore::open(&disk.path, ObjectStoreLimits::default()))
        .collect::<Result<Vec<_>, _>>()?;
    let locator = full.pack_locator_index()?;
    for path in ["first", "second"] {
        let units = full.content_units(path)?;
        let whole_on = directories
            .iter()
            .enumerate()
            .filter_map(|(index, directory)| {
                units
                    .iter()
                    .all(|unit| {
                        locator.locate(unit).is_ok_and(|locations| {
                            locations.iter().any(|location| {
                                matches!(directory.get(&location.pack), Ok(Fetch::Found(_)))
                            })
                        })
                    })
                    .then_some(index)
            })
            .collect::<Vec<_>>();
        assert!(!whole_on.is_empty(), "{path} is whole on no single disk");
    }
    Ok(())
}

#[test]
fn identical_packs_reach_every_store_and_shared_versions_stay_whole() -> TestResult {
    use cipherfs::core::{
        ObjectName, Role,
        storage::{StoreConfig, StoreLocation},
    };
    use cipherfs::sync::{
        Fetch, register_store_content_source, volumes::set_volume_capacity_for_testing,
    };
    use std::{collections::BTreeMap, sync::Arc};

    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let vault = Vault::create(root.join("vault"), "pw")?;
    let recovery = vault.set_up_recovery_key()?;
    let disks = (0..6)
        .map(|i| {
            let path = root.join(format!("disk-{i}"));
            std::fs::create_dir(&path)?;
            Ok(VolumeConfig::new(path))
        })
        .collect::<std::io::Result<Vec<_>>>()?;
    let bias_toward = |chosen: &[usize]| -> TestResult {
        for (i, disk) in disks.iter().enumerate() {
            let capacity = if chosen.contains(&i) { 1024 } else { 256 };
            set_volume_capacity_for_testing(&disk.path, Some(capacity * 1024 * 1024))?;
        }
        Ok(())
    };
    bias_toward(&[0, 1])?;
    let volume_config = add_volume_store(
        &vault,
        disks.clone(),
        2,
        cipherfs::core::ObjectNameEncoding::CURRENT,
    )?;
    let grouped = open_store_for_vault(&vault, &volume_config.location)?;
    let plain_path = root.join("plain");
    std::fs::create_dir(&plain_path)?;
    let plain = DirectoryObjectStore::open(&plain_path, ObjectStoreLimits::default())?;
    let plain_id = VaultSyncEngine::new(&vault, &plain).store_id()?;
    vault.add_store(StoreConfig::new(
        plain_id,
        StoreLocation::Directory {
            path: plain_path,
            cloud_folder: false,
        },
    ))?;
    let volumes: Vec<_> = disks
        .iter()
        .map(|disk| DirectoryObjectStore::open(&disk.path, ObjectStoreLimits::default()))
        .collect::<Result<_, _>>()?;
    let pack_for = |file: &str| -> Result<ObjectName, Box<dyn std::error::Error>> {
        let units = vault.content_units(file)?;
        assert_eq!(units.len(), 1);
        let locations = vault.pack_locator_index()?.locate(&units[0])?;
        assert_eq!(locations.len(), 1);
        Ok(locations[0].pack)
    };
    let copies = |pack: ObjectName| -> Result<Vec<usize>, Box<dyn std::error::Error>> {
        let mut copies = Vec::new();
        for (i, disk) in volumes.iter().enumerate() {
            if matches!(disk.get(&pack)?, Fetch::Found(_)) {
                copies.push(i);
            }
        }
        Ok(copies)
    };

    vault.write_file("first", b"first old version")?;
    VaultSyncEngine::new(&vault, grouped.as_ref()).synchronize()?;
    let old_first = pack_for("first")?;
    assert_eq!(copies(old_first)?, [0, 1]);
    bias_toward(&[2, 3])?;
    vault.write_file("second", b"second old version")?;
    VaultSyncEngine::new(&vault, grouped.as_ref()).synchronize()?;
    let old_second = pack_for("second")?;
    assert_eq!(copies(old_second)?, [2, 3]);

    let first = b"new first version with more ciphertext than the second";
    let second = b"new second version";
    vault.write_file("first", first)?;
    vault.write_file("second", second)?;
    VaultSyncEngine::new(&vault, &plain).synchronize()?;
    let shared = pack_for("first")?;
    assert_eq!(pack_for("second")?, shared);
    VaultSyncEngine::new(&vault, grouped.as_ref()).synchronize()?;
    assert_eq!(copies(shared)?, [0, 1]);
    assert_eq!(copies(old_first)?, [0, 1]);
    assert_eq!(copies(old_second)?, [2, 3]);

    let packs = |store: &dyn ObjectStore| -> Result<BTreeMap<ObjectName, Vec<u8>>, Box<dyn std::error::Error>> {
        let mut result = BTreeMap::new();
        // Both stores use the same registered object-name encoding.
        for entry in store.list("p/", None, 100)?.entries {
            let name = ObjectName::parse_checked(&entry.name)?;
            let Fetch::Found(bytes) = store.get(&name)? else { return Err("listed pack missing".into()) };
            result.insert(name, bytes);
        }
        Ok(result)
    };
    let plain_packs = packs(&plain)?;
    assert_eq!(plain_packs.len(), 3);
    assert_eq!(plain_packs, packs(grouped.as_ref())?);

    let init = vault.init_info()?;
    for (i, disk) in volumes.into_iter().enumerate() {
        let mut envelopes = disk
            .list("r/", None, 100)?
            .entries
            .into_iter()
            .map(
                |entry| match disk.get(&ObjectName::parse_checked(&entry.name)?)? {
                    Fetch::Found(bytes) => Ok(bytes),
                    Fetch::NotArrived => Err("listed recovery envelope missing".into()),
                },
            )
            .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
        recovery_originals::append(&disk, &mut envelopes, None)?;
        let reader = Vault::join_with_recovery_key(
            root.join(format!("reader-{i}")),
            "pw",
            "single disk",
            &init,
            &recovery,
            &envelopes,
            Default::default(),
        )?;
        reader.set_role(Role::Partial)?;
        let disk = Arc::new(disk);
        VaultSyncEngine::new(&reader, disk.as_ref()).synchronize()?;
        register_store_content_source(&reader, disk)?;
        let export = root.join(format!("export-{i}"));
        let report = reader.export_plaintext(&export, Default::default())?;
        if i < 2 {
            assert!(report.missing_content.is_empty());
            assert_eq!(std::fs::read(export.join("first"))?, first);
            assert_eq!(std::fs::read(export.join("second"))?, second);
        } else {
            assert_eq!(report.missing_content.len(), 2);
            assert!(!export.join("first").exists());
            assert!(!export.join("second").exists());
        }
    }
    Ok(())
}

#[cfg(feature = "work-metrics")]
mod scale {
    use super::*;
    use cipherfs::sync::{register_store_content_source, work_metrics::ObservedStore};
    use std::{
        collections::BTreeMap,
        io::{Read, Write},
        path::{Path, PathBuf},
        sync::Arc,
    };

    struct Pattern {
        state: u64,
        remaining: u64,
        pending: [u8; 8],
        next: usize,
    }
    impl Pattern {
        fn new(seed: u64, length: u64) -> Self {
            Self {
                state: seed | 1,
                remaining: length,
                pending: [0; 8],
                next: 8,
            }
        }
    }
    impl Read for Pattern {
        fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
            let count = output.len().min(self.remaining as usize);
            for byte in &mut output[..count] {
                if self.next == 8 {
                    self.state ^= self.state << 13;
                    self.state ^= self.state >> 7;
                    self.state ^= self.state << 17;
                    self.pending = self.state.to_le_bytes();
                    self.next = 0;
                }
                *byte = self.pending[self.next];
                self.next += 1;
            }
            self.remaining -= count as u64;
            Ok(count)
        }
    }
    struct Verify {
        expected: Pattern,
        buffer: Vec<u8>,
        written: u64,
    }
    impl Verify {
        fn new(seed: u64, length: u64) -> Self {
            Self {
                expected: Pattern::new(seed, length),
                buffer: vec![0; 65536],
                written: 0,
            }
        }
    }
    impl Write for Verify {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            for chunk in bytes.chunks(self.buffer.len()) {
                self.expected.read_exact(&mut self.buffer[..chunk.len()])?;
                if chunk != &self.buffer[..chunk.len()] {
                    return Err(std::io::Error::other("streamed plaintext differs"));
                }
            }
            self.written += bytes.len() as u64;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    fn small(index: usize) -> Vec<u8> {
        let mut bytes = vec![0; 128 + index % 128];
        for (offset, byte) in bytes.iter_mut().enumerate() {
            *byte = ((index * 37 + offset * 53) % 251) as u8;
        }
        bytes[..8].copy_from_slice(&(index as u64).to_le_bytes());
        bytes
    }
    fn idle(vault: &Vault, store: &dyn ObjectStore) -> TestResult {
        for _ in 0..64 {
            // This helper explicitly waits for a complete store snapshot.
            let report = VaultSyncEngine::new(vault, store)
                .with_publication_barrier(true)
                .synchronize()?;
            if report.uploaded_segments == 0
                && report.uploaded_packs == 0
                && report.applied_segments == 0
                && report.waiting_for_content_segments == 0
                && !report.position_published
            {
                return Ok(());
            }
        }
        Err("volume store never reached an idle round".into())
    }
    fn metadata_names(root: &Path) -> std::io::Result<BTreeSet<PathBuf>> {
        fn visit(root: &Path, relative: &Path, out: &mut BTreeSet<PathBuf>) -> std::io::Result<()> {
            for entry in std::fs::read_dir(root.join(relative))? {
                let entry = entry?;
                let path = relative.join(entry.file_name());
                if entry.file_type()?.is_dir() {
                    visit(root, &path, out)?;
                } else {
                    out.insert(path);
                }
            }
            Ok(())
        }
        let mut paths = BTreeSet::from([PathBuf::from("cipherfs-store.json")]);
        for prefix in ["v", "s", "i", "r", "m", "f"] {
            if root.join(prefix).is_dir() {
                visit(root, Path::new(prefix), &mut paths)?;
            }
        }
        Ok(paths)
    }
    fn same_file(a: &Path, b: &Path) -> TestResult {
        let length = std::fs::metadata(a)?.len();
        assert_eq!(length, std::fs::metadata(b)?.len());
        let (mut a, mut b) = (std::fs::File::open(a)?, std::fs::File::open(b)?);
        let (mut left, mut right) = (vec![0; 65536], vec![0; 65536]);
        let mut remaining = length;
        while remaining != 0 {
            let count = (remaining as usize).min(left.len());
            a.read_exact(&mut left[..count])?;
            b.read_exact(&mut right[..count])?;
            assert_eq!(left[..count], right[..count]);
            remaining -= count as u64;
        }
        Ok(())
    }
    fn peak_rss_bytes() -> TestResultOption {
        #[cfg(target_os = "linux")]
        {
            let status = std::fs::read_to_string("/proc/self/status")?;
            let line = status
                .lines()
                .find(|line| line.starts_with("VmHWM:"))
                .ok_or("missing VmHWM")?;
            let bytes = line
                .split_whitespace()
                .nth(1)
                .ok_or("missing RSS value")?
                .parse::<u64>()?
                * 1024;
            assert!(
                bytes <= 512 * 1024 * 1024,
                "volume acceptance peak RSS {bytes}"
            );
            Ok(Some(bytes))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(None)
        }
    }
    type TestResultOption = Result<Option<u64>, Box<dyn std::error::Error>>;

    #[test]
    fn six_volumes_hold_ten_thousand_small_files_and_three_whole_large_files() -> TestResult {
        let temporary = tempfile::tempdir()?;
        let root = temporary.path().canonicalize()?;
        let a = Vault::create(root.join("a"), "pw")?;
        let pending = cipherfs::core::vault::PendingDevice::new("full-volume-reader")?;
        let bundle = a.enroll_device(&pending.request()?)?;
        let b = pending.complete(
            root.join("b"),
            "pw",
            &bundle,
            cipherfs::core::LogicalArtifactLimits::default(),
        )?;
        let disks = (0..6)
            .map(|index| {
                let path = root.join(format!("disk-{index}"));
                std::fs::create_dir(&path)?;
                let disk = VolumeConfig::new(path);
                cipherfs::sync::volumes::set_volume_capacity_for_testing(
                    &disk.path,
                    Some(1024 * 1024 * 1024),
                )?;
                Ok(disk)
            })
            .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
        let config = add_volume_store(
            &a,
            disks.clone(),
            2,
            cipherfs::core::ObjectNameEncoding::CURRENT,
        )?;
        let store = Arc::new(ObservedStore::new(open_store_for_vault(
            &a,
            &config.location,
        )?));
        for index in 0..10_000 {
            a.write_file(&format!("small-{index:05}"), &small(index))?;
        }
        eprintln!(
            "{}",
            serde_json::json!({"phase":"ten_thousand_small_files_committed"})
        );
        let large = [
            (17u64, 8u64 * 1024 * 1024),
            (29, 16 * 1024 * 1024),
            (43, 100 * 1024 * 1024),
        ];
        for (index, (seed, length)) in large.iter().enumerate() {
            let staged = a
                .prepare_write(&format!("large-{index}"))?
                .with_size_hint_bytes(Some(*length))
                .read_from_reader(Pattern::new(*seed, *length))?;
            a.commit_write(staged)?;
        }
        eprintln!(
            "{}",
            serde_json::json!({"phase":"three_large_files_committed"})
        );
        idle(&a, store.as_ref())?;
        eprintln!("{}", serde_json::json!({"phase":"first_device_idle"}));
        idle(&b, store.as_ref())?;
        eprintln!(
            "{}",
            serde_json::json!({"phase":"second_device_metadata_idle"})
        );
        register_store_content_source(&b, store.clone())?;
        assert!(b.fetch_missing_content()?.is_complete());
        eprintln!(
            "{}",
            serde_json::json!({"phase":"second_device_content_complete"})
        );
        idle(&a, store.as_ref())?;
        idle(&b, store.as_ref())?;
        assert_eq!(b.list_file_entries("")?.len(), 10_003);
        for index in 0..10_000 {
            assert_eq!(b.read_file(&format!("small-{index:05}"))?, small(index));
        }
        for (index, (seed, length)) in large.iter().enumerate() {
            let mut verify = Verify::new(*seed, *length);
            assert_eq!(
                b.open_file_handle(&format!("large-{index}"))?
                    .read_to_writer(&mut verify)?,
                *length
            );
            assert_eq!(verify.written, *length);
            assert_eq!(verify.expected.remaining, 0);
        }
        eprintln!(
            "{}",
            serde_json::json!({"phase":"second_device_plaintext_compared"})
        );
        let metadata = metadata_names(&disks[0].path)?;
        for disk in &disks[1..] {
            assert_eq!(metadata_names(&disk.path)?, metadata);
            for path in &metadata {
                same_file(&disks[0].path.join(path), &disk.path.join(path))?;
            }
        }
        let mut packs = BTreeMap::<cipherfs::sync::ObjectName, u64>::new();
        for (index, disk) in disks.iter().enumerate() {
            let directory = DirectoryObjectStore::open(&disk.path, ObjectStoreLimits::default())?;
            let mut after = None;
            loop {
                let page = directory.list("", after.as_deref(), 1000)?;
                for entry in page.entries {
                    assert!(
                        ["v", "s", "i", "p", "r"]
                            .contains(&entry.name.split('/').next().ok_or("missing namespace")?)
                    );
                    if entry.name.starts_with("p/") {
                        let name = cipherfs::sync::ObjectName::parse_checked(&entry.name)?;
                        assert!(directory.get_to_writer(&name, &mut std::io::sink())?);
                        *packs.entry(name).or_default() |= 1 << index;
                    }
                }
                if page.next_after.is_none() {
                    break;
                }
                after = page.next_after;
            }
        }
        assert!(!packs.is_empty());
        assert!(packs.values().all(|mask| mask.count_ones() == 2));
        let locators = a.pack_locator_index()?;
        let mut file_masks = BTreeMap::new();
        for path in (0..10_000)
            .map(|i| format!("small-{i:05}"))
            .chain((0..3).map(|i| format!("large-{i}")))
        {
            let mut file_mask = None;
            for unit in a.content_units(&path)? {
                let locations = locators.locate(&unit)?;
                let mask = locations
                    .iter()
                    .filter_map(|location| packs.get(&location.pack))
                    .fold(0, |all, mask| all | mask);
                assert_eq!(mask.count_ones(), 2, "incomplete or split file {path}");
                if let Some(expected) = file_mask {
                    assert_eq!(mask, expected, "versions/units split for {path}");
                } else {
                    file_mask = Some(mask);
                }
                for location in locations
                    .iter()
                    .filter(|location| packs.contains_key(&location.pack))
                {
                    if let Some(previous) = file_masks.insert(location.pack, mask) {
                        assert_eq!(previous, mask, "pack mixed file replica sets");
                    }
                }
            }
        }
        a.fsck(true)?;
        b.fsck(true)?;
        assert_eq!(store.counters().delete_count, 0);
        let peak = peak_rss_bytes()?;
        eprintln!(
            "{}",
            serde_json::json!({"small_files_count":10_000,"large_files_count":3,"largest_file_size_bytes":104857600,"copies_count":2,"packs_count":packs.len(),"peak_rss_bytes":peak,"delete_count":store.counters().delete_count})
        );
        Ok(())
    }
}
