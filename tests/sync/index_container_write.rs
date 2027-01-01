//! Offering the index to stores that hold containers and tail files.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/configured_store.rs"]
mod configured_store;
use configured_store::configure_test_store;

use cipherfs::core::Vault;
use cipherfs::core::index::DeviceId;
use cipherfs::core::index::container;
use cipherfs::core::vault::PendingDevice;
use cipherfs::sync::{
    DirectoryObjectStore, ObjectName, ObjectStore, ObjectStoreLimits, VaultSyncEngine,
    register_store_content_source,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[path = "support/immutable_store.rs"]
mod immutable_store;
use immutable_store::ImmutableStore;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct World {
    root: tempfile::TempDir,
    owner: Vault,
}

fn world() -> Result<World, Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let owner = Vault::create(root.path().canonicalize()?.join("owner"), "pw")?;
    Ok(World { root, owner })
}

impl World {
    fn dir(&self, name: &str) -> PathBuf {
        let path = self.root.path().canonicalize().unwrap().join(name);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn join(&self, name: &str) -> Result<Vault, Box<dyn std::error::Error>> {
        let pending = PendingDevice::new(name)?;
        let bundle = self.owner.enroll_device(&pending.request()?)?;
        Ok(pending.complete(
            self.root.path().canonicalize()?.join(name),
            "pw",
            &bundle,
            cipherfs::core::LogicalArtifactLimits::default(),
        )?)
    }
}

fn directory(path: &Path) -> DirectoryObjectStore {
    DirectoryObjectStore::open(path, ObjectStoreLimits::default()).unwrap()
}

fn files_below(directory: &Path, found: &mut Vec<PathBuf>) {
    if let Ok(entries) = std::fs::read_dir(directory) {
        for entry in entries {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files_below(&path, found);
            } else {
                found.push(path);
            }
        }
    }
}

/// (sealed container files, open tail files) below `i/`, with sizes.
fn index_files(root: &Path) -> (Vec<(PathBuf, u64)>, Vec<(PathBuf, u64)>) {
    let mut all = Vec::new();
    files_below(&root.join("i"), &mut all);
    all.sort();
    let (mut sealed, mut open) = (Vec::new(), Vec::new());
    for path in all {
        let size = std::fs::metadata(&path).unwrap().len();
        if path
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with(".open-")
        {
            open.push((path, size));
        } else {
            sealed.push((path, size));
        }
    }
    (sealed, open)
}

/// Every segment of `device` a store holds in containers and tails, by sequence.
fn stored_segments(root: &Path, device: &DeviceId) -> BTreeMap<u64, Vec<u8>> {
    let (sealed, open) = index_files(root);
    let mut found = BTreeMap::new();
    for (path, _) in sealed.into_iter().chain(open) {
        let bytes = std::fs::read(&path).unwrap();
        let scanned = container::scan(&bytes).unwrap();
        for entry in scanned.entries {
            if entry.device != *device {
                continue;
            }
            let segment = bytes[entry.offset..entry.offset + entry.len].to_vec();
            if let Some(previous) = found.insert(entry.seq, segment.clone()) {
                assert_eq!(
                    previous, segment,
                    "seq {} differs between copies",
                    entry.seq
                );
            }
        }
    }
    found
}

fn own_top(vault: &Vault) -> u64 {
    let device = vault.device_id().unwrap();
    vault
        .local_frontier()
        .unwrap()
        .into_iter()
        .find(|segment| segment.device == device)
        .map_or(0, |segment| segment.seq)
}

fn barrier_sync(vault: &Vault, store: &dyn ObjectStore) {
    configure_test_store(&vault, store, false).expect("configure store");
    VaultSyncEngine::new(vault, store)
        .with_publication_barrier(true)
        .synchronize()
        .unwrap();
}

#[test]
fn an_appendable_directory_holds_each_sealed_segment_at_once_and_a_new_vault_reads_it() -> TestResult
{
    let world = world()?;
    let store: Arc<dyn ObjectStore> = Arc::new(directory(&world.dir("store")));
    let reader = world.join("reader")?;
    for index in 0..4 {
        world
            .owner
            .write_file(&format!("note-{index}"), format!("text {index}").as_bytes())?;
        barrier_sync(&world.owner, store.as_ref());
        let device = world.owner.device_id()?;
        let held = stored_segments(&world.dir("store"), &device);
        assert_eq!(
            held.keys().next_back().copied(),
            Some(own_top(&world.owner)),
            "round {index}: the store lags the local log"
        );
    }
    let (_, open) = index_files(&world.dir("store"));
    assert!(!open.is_empty());
    register_store_content_source(&reader, store.clone())?;
    configure_test_store(&reader, store.as_ref(), false)?;
    VaultSyncEngine::new(&reader, store.as_ref()).synchronize()?;
    assert_eq!(reader.read_file("note-3")?, b"text 3");
    Ok(())
}

#[test]
fn an_immutable_store_waits_for_a_barrier_or_enough_segments() -> TestResult {
    let world = world()?;
    let target = 16 * 1024;
    let store = ImmutableStore::new(directory(&world.dir("store")), target);
    let device = world.owner.device_id()?;
    world.owner.write_file("quiet", b"x")?;
    world.owner.flush_pending_records()?;
    configure_test_store(&world.owner, &store, false)?;
    VaultSyncEngine::new(&world.owner, &store).synchronize()?;
    let (sealed, open) = index_files(&world.dir("store"));
    assert!(sealed.is_empty() && open.is_empty(), "nothing is due yet");
    assert_eq!(
        store.append_calls.load(std::sync::atomic::Ordering::SeqCst),
        0
    );

    barrier_sync(&world.owner, &store);
    let (sealed, open) = index_files(&world.dir("store"));
    assert!(!sealed.is_empty(), "a barrier uploads the small remainder");
    assert!(open.is_empty());
    assert_eq!(
        stored_segments(&world.dir("store"), &device)
            .keys()
            .next_back()
            .copied(),
        Some(own_top(&world.owner))
    );

    // Without barriers only containers of at least the target go out.
    let after_barrier = sealed.len();
    let mut rounds = 0;
    while index_files(&world.dir("store")).0.len() < after_barrier + 2 {
        rounds += 1;
        assert!(rounds < 400, "no further container within the write budget");
        for file in 0..25 {
            world
                .owner
                .write_file(&format!("bulk-{rounds}-{file}"), &[7u8; 64])?;
        }
        world.owner.flush_pending_records()?;
        configure_test_store(&world.owner, &store, false)?;
        VaultSyncEngine::new(&world.owner, &store).synchronize()?;
    }
    let (sealed, open) = index_files(&world.dir("store"));
    assert!(open.is_empty());
    for (path, size) in &sealed[after_barrier..] {
        assert!(*size >= target, "{} is {} bytes", path.display(), size);
    }
    assert_eq!(
        store.append_calls.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    Ok(())
}

#[test]
fn a_relay_writes_the_segments_of_another_author_into_its_own_store() -> TestResult {
    let world = world()?;
    let source: Arc<dyn ObjectStore> = Arc::new(directory(&world.dir("source")));
    let relay_store: Arc<dyn ObjectStore> = Arc::new(directory(&world.dir("relay")));
    let relay = world.join("relay-device")?;
    let late = world.join("late-device")?;
    world.owner.write_file("shared", b"from the owner")?;
    barrier_sync(&world.owner, source.as_ref());
    barrier_sync(&relay, source.as_ref());
    barrier_sync(&relay, relay_store.as_ref());
    let owner = world.owner.device_id()?;
    let relayed = stored_segments(&world.dir("relay"), &owner);
    assert!(!relayed.is_empty());
    for (seq, bytes) in &relayed {
        assert_eq!(&world.owner.segment(&owner, *seq)?.unwrap().1, bytes);
    }
    register_store_content_source(&late, source.clone())?;
    VaultSyncEngine::new(&late, relay_store.as_ref()).synchronize()?;
    let held = late
        .local_frontier()?
        .into_iter()
        .find(|segment| segment.device == owner)
        .map_or(0, |segment| segment.seq);
    assert_eq!(held, *relayed.keys().next_back().unwrap());
    Ok(())
}

#[test]
fn an_appendable_and_an_immutable_store_receive_identical_segment_bytes() -> TestResult {
    let world = world()?;
    let appendable = directory(&world.dir("appendable"));
    let immutable = ImmutableStore::new(directory(&world.dir("immutable")), 16 * 1024);
    let device = world.owner.device_id()?;
    for index in 0..5 {
        world
            .owner
            .write_file(&format!("both-{index}"), format!("body {index}").as_bytes())?;
        barrier_sync(&world.owner, &appendable);
        barrier_sync(&world.owner, &immutable);
    }
    let left = stored_segments(&world.dir("appendable"), &device);
    let right = stored_segments(&world.dir("immutable"), &device);
    // A round can seal one more position segment, so the store written last
    // may hold a longer prefix; every sequence both hold is identical.
    assert!(right.len() >= left.len());
    assert!(left.keys().all(|seq| right.contains_key(seq)));
    for (seq, bytes) in &left {
        assert_eq!(&right[seq], bytes);
        assert_eq!(&world.owner.segment(&device, *seq)?.unwrap().1, bytes);
    }
    let (sealed, _) = index_files(&world.dir("immutable"));
    assert!(!sealed.is_empty());
    let name_check: Vec<ObjectName> = sealed
        .iter()
        .filter_map(|(path, _)| {
            // Object names use `/` on every platform.
            let relative = path
                .strip_prefix(world.dir("immutable"))
                .ok()?
                .components()
                .map(|component| component.as_os_str().to_str())
                .collect::<Option<Vec<_>>>()?
                .join("/");
            ObjectName::parse(&relative)
        })
        .collect();
    assert_eq!(name_check.len(), sealed.len());
    Ok(())
}

/// Write `count` files, each flushed into its own segment, with segments of
/// roughly `segment_bytes` made by long file names.
fn write_small_segments(vault: &Vault, count: usize, name_bytes: usize) {
    let mut options = vault.write_options().unwrap();
    options.publisher.publish_window_ms = 0;
    vault.set_write_options(options).unwrap();
    for index in 0..count {
        let name = format!("{index:05}-{}", "n".repeat(name_bytes));
        let name = format!("{}/{name}", "d".repeat(name_bytes / 2));
        vault.write_file(&name, b"x").unwrap();
        vault.flush_pending_records().unwrap();
    }
}

#[test]
fn an_immutable_store_gathers_far_more_than_the_single_segment_cap_into_one_container() -> TestResult
{
    let world = world()?;
    let target = 262_144;
    let store = ImmutableStore::new(directory(&world.dir("store")), target);
    write_small_segments(&world.owner, 300, 320);
    let device = world.owner.device_id()?;
    let sizes: Vec<usize> = (1..=own_top(&world.owner))
        .map(|seq| world.owner.segment(&device, seq).unwrap().unwrap().1.len())
        .collect();
    assert!(sizes.iter().sum::<usize>() > target as usize);
    configure_test_store(&world.owner, &store, false)?;
    VaultSyncEngine::new(&world.owner, &store).synchronize()?;
    let (sealed, open) = index_files(&world.dir("store"));
    assert!(open.is_empty());
    assert!(!sealed.is_empty(), "no container went out");
    let mut widest = 0;
    for (path, size) in &sealed {
        assert!(*size >= target, "{} is {} bytes", path.display(), size);
        let entries = container::decode_sealed(&std::fs::read(path)?)?;
        widest = widest.max(entries.len());
    }
    assert!(widest > 128, "the widest container holds {widest} segments");
    Ok(())
}
