//! Acceptance of the index container layout on real stores: an appendable
//! directory, a store that only takes complete containers, two vaults on the
//! two kinds, and a three-volume group with a volume that goes offline.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "support/configured_store.rs"]
mod configured_store;
use configured_store::configure_test_store;

#[path = "support/recovery_originals.rs"]
mod recovery_originals;

use cipherfs::core::index::DeviceId;
use cipherfs::core::index::container;
use cipherfs::core::storage::VolumeConfig;
use cipherfs::core::vault::PendingDevice;
use cipherfs::core::{LogicalArtifactLimits, RecoveryKey, Role, Vault};
use cipherfs::sync::volumes::{VolumeGroupStore, add_volume_store};
use cipherfs::sync::{
    DirectoryObjectStore, Fetch, ObjectName, ObjectStore, ObjectStoreLimits, VaultSyncEngine,
    register_store_content_source,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

#[path = "support/immutable_store.rs"]
mod immutable_store;
use immutable_store::ImmutableStore;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The container size the acceptance runs seal at.
const TARGET: u64 = 262_144;
/// Writing this many files without sealing three containers fails the run.
const WRITE_BUDGET: usize = 2000;

fn directory(path: &Path) -> DirectoryObjectStore {
    std::fs::create_dir_all(path).unwrap();
    DirectoryObjectStore::open(path, ObjectStoreLimits::default())
        .unwrap()
        .with_index_container_target_bytes(TARGET)
        .unwrap()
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

/// (sealed container files, open tail files) below `i/` of one root, with sizes.
fn index_files(root: &Path) -> (Vec<(PathBuf, u64)>, Vec<(PathBuf, u64)>) {
    let mut all = Vec::new();
    files_below(&root.join("i"), &mut all);
    all.sort();
    let (mut sealed, mut open) = (Vec::new(), Vec::new());
    for path in all {
        let size = std::fs::metadata(&path).unwrap().len();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        if name.starts_with(".open-") {
            open.push((path, size));
        } else {
            sealed.push((path, size));
        }
    }
    (sealed, open)
}

/// Every segment of `device` below one root, by sequence; a sequence held in two
/// places must carry the same bytes.
fn stored_segments(root: &Path, device: &DeviceId) -> BTreeMap<u64, Vec<u8>> {
    let (sealed, open) = index_files(root);
    let mut found = BTreeMap::new();
    for (path, _) in sealed.into_iter().chain(open) {
        let bytes = std::fs::read(&path).unwrap();
        for entry in container::scan(&bytes).unwrap().entries {
            if entry.device != *device {
                continue;
            }
            let segment = bytes[entry.offset..entry.offset + entry.len].to_vec();
            if let Some(previous) = found.insert(entry.seq, segment.clone()) {
                assert_eq!(previous, segment, "sequence {} differs", entry.seq);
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

fn body(index: usize) -> Vec<u8> {
    format!("acceptance file {index} {}", "x".repeat(40 + index % 90)).into_bytes()
}

/// A vault built only from the store and the recovery key, synchronized until
/// nothing is left pending.
fn recover_from_store(
    path: &Path,
    owner: &Vault,
    key: &RecoveryKey,
    store: &Arc<dyn ObjectStore>,
) -> Vault {
    let mut envelopes = Vec::new();
    let mut after = None;
    loop {
        let page = store.list("r/", after.as_deref(), 1000).unwrap();
        for entry in &page.entries {
            let name = ObjectName::parse(&entry.name).unwrap();
            let Fetch::Found(bytes) = store.get(&name).unwrap() else {
                panic!("recovery object missing");
            };
            envelopes.push(bytes);
        }
        after = page.next_after;
        if after.is_none() {
            break;
        }
    }
    recovery_originals::append(store.as_ref(), &mut envelopes, None).unwrap();
    let vault = Vault::join_with_recovery_key(
        path,
        "pw",
        "store-only reader",
        &owner.init_info().unwrap(),
        key,
        &envelopes,
        LogicalArtifactLimits::default(),
    )
    .unwrap();
    vault.set_role(Role::Partial).unwrap();
    for _ in 0..8 {
        configure_test_store(&vault, store.as_ref(), false).expect("configure store");
        let report = VaultSyncEngine::new(&vault, store.as_ref())
            .synchronize()
            .unwrap();
        if report.pending_segments == 0 {
            break;
        }
    }
    register_store_content_source(&vault, store.clone()).unwrap();
    vault
}

/// Sizes of the sealed containers and open tails below one root, appended as a
/// JSON line to the file named by `CIPHERFS_INDEX_CONTAINER_STATS_PATH`, if set.
fn record_stats(label: &str, root: &Path) {
    let Some(target) = std::env::var_os("CIPHERFS_INDEX_CONTAINER_STATS_PATH") else {
        return;
    };
    let (sealed, open) = index_files(root);
    let line = format!(
        "{{\"run\":\"{label}\",\"sealed_sizes_bytes\":{:?},\"open_tail_sizes_bytes\":{:?}}}\n",
        sealed.iter().map(|(_, size)| *size).collect::<Vec<_>>(),
        open.iter().map(|(_, size)| *size).collect::<Vec<_>>()
    );
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(target)
        .unwrap();
    std::io::Write::write_all(&mut file, line.as_bytes()).unwrap();
}

/// The object name of a stored file: its path below the root with `/`
/// between components on every platform.
fn object_name(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap()
        .components()
        .map(|component| component.as_os_str().to_str().unwrap())
        .collect::<Vec<_>>()
        .join("/")
}

fn every_index_file_is_a_container_or_a_tail(root: &Path) {
    let (sealed, open) = index_files(root);
    let mut sealed_last: BTreeMap<PathBuf, u64> = BTreeMap::new();
    for (path, _) in &sealed {
        let relative = &object_name(root, path);
        let Some(ObjectName::SegmentContainer { last, .. }) = ObjectName::parse(relative) else {
            panic!("single-segment shaped object {relative}");
        };
        let author = path.parent().unwrap().parent().unwrap().to_owned();
        let slot = sealed_last.entry(author).or_default();
        *slot = (*slot).max(last);
    }
    // A tail the sealed containers already cover is stale and not counted; it is
    // never read, written or deleted.
    let mut authors = BTreeSet::new();
    for (path, _) in &open {
        let author = path.parent().unwrap().parent().unwrap().to_owned();
        let name = path.file_name().unwrap().to_str().unwrap();
        let first = u64::from_str_radix(&name[".open-".len()..], 16).unwrap();
        if first <= sealed_last.get(&author).copied().unwrap_or(0) {
            continue;
        }
        assert!(
            authors.insert(author),
            "two active open tails for one author"
        );
    }
}

#[test]
fn slow_writes_to_an_appendable_directory_seal_containers_and_stay_readable() -> TestResult {
    let root = tempfile::tempdir()?;
    let base = root.path().canonicalize()?;
    let (mut owner, key) = Vault::create_with_recovery_key(base.join("owner"), "pw")?;
    let pending = PendingDevice::new("peer")?;
    let bundle = owner.enroll_device(&pending.request()?)?;
    let peer = pending.complete(
        base.join("peer"),
        "pw",
        &bundle,
        LogicalArtifactLimits::default(),
    )?;
    let store_path = base.join("store");
    let store: Arc<dyn ObjectStore> = Arc::new(directory(&store_path));
    assert!(store.index_appendable());
    let mut reopened = 0;
    let mut last = String::new();
    let mut rounds = 0;
    while index_files(&store_path).0.len() < 3 {
        assert!(
            rounds < WRITE_BUDGET,
            "fewer than three containers after {WRITE_BUDGET} files"
        );
        last = format!("slow-{rounds}");
        owner.write_file(&last, &body(rounds))?;
        barrier_sync(&owner, store.as_ref());
        let device = owner.device_id()?;
        assert_eq!(
            stored_segments(&store_path, &device)
                .keys()
                .next_back()
                .copied(),
            Some(own_top(&owner)),
            "round {rounds}: the store lags the local log"
        );
        rounds += 1;
        if rounds % 40 == 0 && reopened < 2 {
            // The vault is closed and opened again between rounds.
            owner.close()?;
            owner = Vault::open(base.join("owner"), "pw")?;
            reopened += 1;
        }
        if rounds % 25 == 0 {
            // A peer's import and its own segments go through the same store.
            barrier_sync(&peer, store.as_ref());
            peer.write_file(&format!("peer-{rounds}"), &body(rounds + 7))?;
            barrier_sync(&peer, store.as_ref());
            barrier_sync(&owner, store.as_ref());
        }
        if rounds % 50 == 0 {
            let reader =
                recover_from_store(&base.join(format!("reader-{rounds}")), &owner, &key, &store);
            assert_eq!(reader.read_file(&last)?, body(rounds - 1), "round {rounds}");
            reader.close()?;
        }
    }
    assert_eq!(reopened, 2, "the run was too short to reopen twice");
    let (sealed, _) = index_files(&store_path);
    for (path, size) in &sealed {
        assert!(*size >= TARGET, "{} holds {size} bytes", path.display());
    }
    every_index_file_is_a_container_or_a_tail(&store_path);
    record_stats("appendable-directory", &store_path);
    let reader = recover_from_store(&base.join("reader-final"), &owner, &key, &store);
    assert_eq!(reader.read_file(&last)?, body(rounds - 1));
    Ok(())
}

#[test]
fn the_same_writes_to_a_store_without_appends_send_only_complete_containers() -> TestResult {
    let root = tempfile::tempdir()?;
    let base = root.path().canonicalize()?;
    let (owner, key) = Vault::create_with_recovery_key(base.join("owner"), "pw")?;
    // Writes keep coming, so the remainder waits for its longest wait; make
    // that longer than the run so only complete containers can go out.
    let mut options = owner.write_options()?;
    options.remote_packs.index_stub_max_wait_ms = 3_600_000;
    owner.set_write_options(options)?;
    let store_path = base.join("store");
    let immutable = Arc::new(ImmutableStore::new(directory(&store_path), TARGET));
    let store: Arc<dyn ObjectStore> = immutable.clone();
    let mut written = 0;
    let mut rounds = 0;
    while index_files(&store_path).0.len() < 3 {
        assert!(
            written < WRITE_BUDGET,
            "fewer than three containers after {written} files"
        );
        owner.write_file(&format!("slow-{written}"), &body(written))?;
        written += 1;
        owner.flush_pending_records()?;
        // No barrier: a round may only send containers that reached the target.
        configure_test_store(&owner, store.as_ref(), false)?;
        VaultSyncEngine::new(&owner, store.as_ref()).synchronize()?;
        let (sealed, open) = index_files(&store_path);
        assert!(open.is_empty(), "round {rounds}: a tail file appeared");
        for (path, size) in &sealed {
            assert!(
                *size >= TARGET,
                "round {rounds}: {} holds {size} bytes without a barrier",
                path.display()
            );
        }
        rounds += 1;
    }
    assert_eq!(immutable.append_calls.load(Ordering::SeqCst), 0);
    // A barrier sends the remainder, after which a store-only reader sees everything.
    barrier_sync(&owner, store.as_ref());
    assert_eq!(immutable.append_calls.load(Ordering::SeqCst), 0);
    let (_, open) = index_files(&store_path);
    assert!(open.is_empty());
    every_index_file_is_a_container_or_a_tail(&store_path);
    record_stats("immutable-store", &store_path);
    let device = owner.device_id()?;
    assert_eq!(
        stored_segments(&store_path, &device)
            .keys()
            .next_back()
            .copied(),
        Some(own_top(&owner))
    );
    let reader = recover_from_store(&base.join("reader"), &owner, &key, &store);
    assert_eq!(
        reader.read_file(&format!("slow-{}", rounds - 1))?,
        body(rounds - 1)
    );
    Ok(())
}

#[test]
fn two_vaults_on_the_two_kinds_of_store_end_with_the_same_files_and_segments() -> TestResult {
    let root = tempfile::tempdir()?;
    let base = root.path().canonicalize()?;
    let a = Vault::create(base.join("a"), "pw")?;
    let pending = PendingDevice::new("b")?;
    let bundle = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(
        base.join("b"),
        "pw",
        &bundle,
        LogicalArtifactLimits::default(),
    )?;
    a.add_content_source(b.cached_ciphertext_source()?)?;
    b.add_content_source(a.cached_ciphertext_source()?)?;
    let appendable = base.join("appendable");
    let immutable_path = base.join("immutable");
    let on_a = directory(&appendable);
    let on_b = ImmutableStore::new(directory(&immutable_path), TARGET);
    let exchange = |from: &Vault, to: &Vault| {
        for (_, bytes) in from.export_segments_since(&[]).unwrap() {
            to.import_segment(&bytes).unwrap();
        }
    };
    for round in 0..8 {
        a.write_file(&format!("from-a-{round}"), &body(round))?;
        b.write_file(&format!("from-b-{round}"), &body(round + 100))?;
        a.flush_pending_records()?;
        b.flush_pending_records()?;
        exchange(&a, &b);
        exchange(&b, &a);
        barrier_sync(&a, &on_a);
        barrier_sync(&b, &on_b);
    }
    // Both devices hold every segment now; one more barrier round lets each
    // store catch up with the other author.
    exchange(&a, &b);
    exchange(&b, &a);
    barrier_sync(&a, &on_a);
    barrier_sync(&b, &on_b);
    let listing = |vault: &Vault| -> BTreeMap<String, Vec<u8>> {
        vault
            .list_files()
            .unwrap()
            .into_iter()
            .map(|entry| (entry.path.clone(), vault.read_file(&entry.path).unwrap()))
            .collect()
    };
    let (files_a, files_b) = (listing(&a), listing(&b));
    assert_eq!(files_a.len(), 16);
    assert_eq!(files_a, files_b);
    for author in [a.device_id()?, b.device_id()?] {
        let left = stored_segments(&appendable, &author);
        let right = stored_segments(&immutable_path, &author);
        assert!(!left.is_empty() && !right.is_empty());
        let common: Vec<u64> = left
            .keys()
            .filter(|seq| right.contains_key(seq))
            .copied()
            .collect();
        assert!(!common.is_empty());
        for seq in common {
            assert_eq!(left[&seq], right[&seq], "sequence {seq} differs");
        }
    }
    Ok(())
}

#[test]
fn a_volume_that_goes_offline_and_returns_ends_with_the_same_containers() -> TestResult {
    let root = tempfile::tempdir()?;
    let base = root.path().canonicalize()?;
    let (owner, key) = Vault::create_with_recovery_key(base.join("owner"), "pw")?;
    let disks: Vec<PathBuf> = (0..3)
        .map(|n| {
            let disk = base.join(format!("disk-{n}"));
            std::fs::create_dir(&disk).unwrap();
            disk
        })
        .collect();
    let config = add_volume_store(
        &owner,
        // A simulated capacity keeps the 5% free-space reserve independent of
        // how full the host disk is.
        disks
            .iter()
            .cloned()
            .map(|disk| {
                let volume = VolumeConfig::new(disk);
                cipherfs::sync::volumes::set_volume_capacity_for_testing(
                    &volume.path,
                    Some(1024 * 1024 * 1024),
                )
                .unwrap();
                volume
            })
            .collect(),
        2,
        cipherfs::core::ObjectNameEncoding::CURRENT,
    )?;
    let group =
        VolumeGroupStore::open(&config.location)?.with_index_container_target_bytes(TARGET)?;
    assert!(group.index_appendable());
    let store: Arc<dyn ObjectStore> = Arc::new(group);
    let away = base.join("disk-1-away");
    let mut rounds = 0;
    let mut offline = false;
    let mut returned = false;
    while !returned || index_files(&disks[0]).0.len() < 3 {
        assert!(
            rounds < WRITE_BUDGET,
            "fewer than three containers after {WRITE_BUDGET} files"
        );
        if rounds == 60 && !offline {
            std::fs::rename(&disks[1], &away)?;
            offline = true;
        }
        if rounds == 120 && offline && !returned {
            std::fs::rename(&away, &disks[1])?;
            returned = true;
        }
        owner.write_file(&format!("slow-{rounds}"), &body(rounds))?;
        barrier_sync(&owner, store.as_ref());
        rounds += 1;
    }
    // One more round lets the returned volume catch up through the group.
    barrier_sync(&owner, store.as_ref());
    owner.write_file("last", b"after the volume came back")?;
    barrier_sync(&owner, store.as_ref());
    let sealed_sets: Vec<BTreeMap<String, Vec<u8>>> = disks
        .iter()
        .map(|disk| {
            index_files(disk)
                .0
                .into_iter()
                .map(|(path, _)| {
                    (
                        path.strip_prefix(disk)
                            .unwrap()
                            .to_str()
                            .unwrap()
                            .to_owned(),
                        std::fs::read(path).unwrap(),
                    )
                })
                .collect()
        })
        .collect();
    assert!(sealed_sets[0].len() >= 3);
    assert_eq!(sealed_sets[0], sealed_sets[1]);
    assert_eq!(sealed_sets[0], sealed_sets[2]);
    for (n, disk) in disks.iter().enumerate() {
        every_index_file_is_a_container_or_a_tail(disk);
        record_stats(&format!("volume-{n}"), disk);
    }
    let reader = recover_from_store(&base.join("reader"), &owner, &key, &store);
    assert_eq!(reader.read_file("last")?, b"after the volume came back");
    Ok(())
}

/// Upload every remainder as soon as a round sees it.
fn upload_remainders_at_once(vault: &Vault) {
    let mut options = vault.write_options().unwrap();
    options.publisher.publish_window_ms = 0;
    options.remote_packs.index_stub_quiet_ms = 0;
    options.remote_packs.index_stub_max_wait_ms = 0;
    vault.set_write_options(options).unwrap();
}

/// (first, last, bytes) of every sealed index container below one root.
fn container_bounds(root: &Path) -> Vec<(u64, u64, u64)> {
    index_files(root)
        .0
        .iter()
        .map(|(path, _)| {
            let relative = &object_name(root, path);
            match ObjectName::parse(relative).unwrap() {
                ObjectName::SegmentContainer {
                    first, last, len, ..
                } => (first, last, len),
                other => panic!("{relative} is not a container: {other:?}"),
            }
        })
        .collect()
}

/// Containers below the target that no wider container covers: the small
/// objects a store would keep if the covered duplicates were cleaned up.
fn uncovered_small_containers(root: &Path) -> usize {
    let bounds = container_bounds(root);
    bounds
        .iter()
        .filter(|(first, last, len)| {
            *len < TARGET
                && !bounds.iter().any(|(wider_first, wider_last, _)| {
                    wider_first <= first
                        && wider_last >= last
                        && wider_last - wider_first > last - first
                })
        })
        .count()
}

/// The most segments any sealed index container holds.
fn widest_container(root: &Path) -> u64 {
    container_bounds(root)
        .iter()
        .map(|(first, last, _)| last - first + 1)
        .max()
        .unwrap_or(0)
}

#[test]
fn small_writes_reach_an_immutable_store_at_once_and_merge_into_full_containers() -> TestResult {
    let root = tempfile::tempdir()?;
    let base = root.path().canonicalize()?;
    let (owner, key) = Vault::create_with_recovery_key(base.join("owner"), "pw")?;
    upload_remainders_at_once(&owner);
    let store_path = base.join("store");
    let immutable = Arc::new(ImmutableStore::new(directory(&store_path), TARGET));
    let store: Arc<dyn ObjectStore> = immutable.clone();
    let device = owner.device_id()?;
    let mut written = 0;
    let mut most_small = 0;
    while !container_bounds(&store_path)
        .iter()
        .any(|(_, _, len)| *len >= TARGET)
    {
        assert!(
            written < WRITE_BUDGET,
            "no full container after {written} files"
        );
        owner.write_file(&format!("prompt-{written}"), &body(written))?;
        owner.flush_pending_records()?;
        // No barrier: the write is in the store after this one round.
        configure_test_store(&owner, store.as_ref(), false)?;
        VaultSyncEngine::new(&owner, store.as_ref()).synchronize()?;
        assert_eq!(
            stored_segments(&store_path, &device)
                .keys()
                .next_back()
                .copied(),
            Some(own_top(&owner)),
            "file {written} did not reach the store in its round"
        );
        let smalls = container_bounds(&store_path)
            .iter()
            .filter(|(_, _, len)| *len < TARGET)
            .count();
        most_small = most_small.max(smalls);
        written += 1;
    }
    // Every write goes out alone, yet merging and deleting the covered
    // containers keep the small objects in the store bounded.
    assert!(most_small <= 40, "{most_small} small containers at once");
    assert!(immutable.delete_calls.load(Ordering::SeqCst) > 0);
    let smalls_left = container_bounds(&store_path)
        .iter()
        .filter(|(_, _, len)| *len < TARGET)
        .count();
    assert_eq!(
        uncovered_small_containers(&store_path),
        smalls_left,
        "covered small containers were left behind"
    );
    let (_, open) = index_files(&store_path);
    assert!(open.is_empty());
    every_index_file_is_a_container_or_a_tail(&store_path);
    record_stats("immutable-store-prompt", &store_path);
    let reader = recover_from_store(&base.join("reader"), &owner, &key, &store);
    assert_eq!(reader.read_file("prompt-0")?, body(0));
    assert_eq!(
        reader.read_file(&format!("prompt-{}", written - 1))?,
        body(written - 1)
    );
    Ok(())
}

/// A store that refuses deletion, holding merged containers beside the small
/// ones they cover after `writes` prompt writes; returns the owner, its
/// recovery key and the paths of the run.
fn covered_containers_kept(
    base: &Path,
    writes: usize,
) -> Result<(Vault, RecoveryKey, PathBuf, Arc<ImmutableStore>), Box<dyn std::error::Error>> {
    let (owner, key) = Vault::create_with_recovery_key(base.join("owner"), "pw")?;
    upload_remainders_at_once(&owner);
    let store_path = base.join("store");
    let immutable = Arc::new(ImmutableStore {
        deny_delete: true,
        ..ImmutableStore::new(directory(&store_path), TARGET)
    });
    configure_test_store(&owner, immutable.as_ref(), false)?;
    for index in 0..writes {
        owner.write_file(&format!("kept-{index}"), &body(index))?;
        owner.flush_pending_records()?;
        VaultSyncEngine::new(&owner, immutable.as_ref()).synchronize()?;
    }
    // Another round lets the last small containers merge.
    VaultSyncEngine::new(&owner, immutable.as_ref()).synchronize()?;
    Ok((owner, key, store_path, immutable))
}

#[test]
fn a_store_that_refuses_deletion_keeps_covered_containers_until_prune() -> TestResult {
    let root = tempfile::tempdir()?;
    let base = root.path().canonicalize()?;
    let writes = 40;
    let (owner, key, store_path, immutable) = covered_containers_kept(&base, writes)?;
    let store: Arc<dyn ObjectStore> = immutable.clone();
    let device = owner.device_id()?;
    assert!(
        widest_container(&store_path) >= 8,
        "no merged container holds eight or more segments"
    );
    assert!(
        container_bounds(&store_path).len() > writes,
        "covered containers disappeared although deletion is refused"
    );
    // One refusal is enough; the process stops asking.
    assert_eq!(immutable.delete_calls.load(Ordering::SeqCst), 1);
    // Overlapping containers carry identical bytes for every sequence.
    assert_eq!(
        stored_segments(&store_path, &device)
            .keys()
            .next_back()
            .copied(),
        Some(own_top(&owner))
    );
    let reader = recover_from_store(&base.join("reader"), &owner, &key, &store);
    for index in [0, writes / 2, writes - 1] {
        assert_eq!(reader.read_file(&format!("kept-{index}"))?, body(index));
    }

    // The cleanup runs with credentials that may delete: here the directory itself.
    let cleaner = directory(&store_path);
    let report = cipherfs::sync::prune_index_containers(&cleaner, false)?;
    assert!(report.covered_count > 0, "{report:?}");
    assert_eq!((report.deleted_count, report.unverified_count), (0, 0));
    let before = container_bounds(&store_path).len();
    assert_eq!(before as u64, report.containers_count);
    let applied = cipherfs::sync::prune_index_containers(&cleaner, true)?;
    assert_eq!(applied.deleted_count, report.covered_count);
    assert_eq!(
        container_bounds(&store_path).len() as u64,
        report.containers_count - report.covered_count
    );
    let smalls_left = container_bounds(&store_path)
        .iter()
        .filter(|(_, _, len)| *len < TARGET)
        .count();
    assert_eq!(uncovered_small_containers(&store_path), smalls_left);
    assert_eq!(
        cipherfs::sync::prune_index_containers(&cleaner, true)?.covered_count,
        0
    );
    let reader = recover_from_store(&base.join("reader-after-prune"), &owner, &key, &store);
    for index in [0, writes / 2, writes - 1] {
        assert_eq!(reader.read_file(&format!("kept-{index}"))?, body(index));
    }
    Ok(())
}

#[test]
fn prune_keeps_containers_whose_cover_does_not_verify() -> TestResult {
    let root = tempfile::tempdir()?;
    let base = root.path().canonicalize()?;
    let (_owner, _key, store_path, _immutable) = covered_containers_kept(&base, 16)?;
    // Damage the widest container: what it covers can no longer be proven duplicated.
    let (widest, _) = index_files(&store_path)
        .0
        .into_iter()
        .max_by_key(|(path, _)| {
            container::decode_sealed(&std::fs::read(path).unwrap())
                .map(|entries| entries.len())
                .unwrap_or(0)
        })
        .unwrap();
    let mut bytes = std::fs::read(&widest)?;
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    std::fs::write(&widest, bytes)?;
    let before = container_bounds(&store_path).len();
    let report = cipherfs::sync::prune_index_containers(&directory(&store_path), true)?;
    assert!(report.unverified_count > 0, "{report:?}");
    assert_eq!(
        container_bounds(&store_path).len() as u64,
        before as u64 - report.deleted_count
    );
    Ok(())
}
