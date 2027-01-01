use cipherfs::core::{
    Vault,
    index::Role,
    storage::{StoreConfig, VolumeConfig},
};
use cipherfs::sync::{
    DirectoryObjectStore, Fetch, ObjectName, ObjectStore, ObjectStoreLimits, VaultSyncEngine,
    open_store_for_vault, register_store_content_source,
    volumes::{add_volume_store, read_volume_descriptor},
};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
};
type TestResult = Result<(), Box<dyn std::error::Error>>;
struct Fixture {
    root: tempfile::TempDir,
    a: Vault,
    b: Vault,
    disks: Vec<VolumeConfig>,
    config: StoreConfig,
    store: Arc<dyn ObjectStore>,
}
fn fixture(capacity: u64) -> Result<Fixture, Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let path = root.path().canonicalize()?;
    let a = Vault::create(path.join("a"), "pw")?;
    let pending = cipherfs::core::vault::PendingDevice::new("degraded-reader")?;
    let bundle = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(
        path.join("b"),
        "pw",
        &bundle,
        cipherfs::core::LogicalArtifactLimits::default(),
    )?;
    let disks = (0..6)
        .map(|n| {
            let path = path.join(format!("disk-{n}"));
            std::fs::create_dir(&path)?;
            let disk = VolumeConfig::new(path);
            cipherfs::sync::volumes::set_volume_capacity_for_testing(&disk.path, Some(capacity))?;
            Ok(disk)
        })
        .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
    let config = add_volume_store(
        &a,
        disks.clone(),
        2,
        cipherfs::core::ObjectNameEncoding::CURRENT,
    )?;
    let store = open_store_for_vault(&a, &config.location)?;
    Ok(Fixture {
        root,
        a,
        b,
        disks,
        config,
        store,
    })
}
fn noise(length: usize) -> Vec<u8> {
    let mut state = 0x7a1b62cf905384d1u64;
    let mut bytes = Vec::with_capacity(length);
    while bytes.len() < length {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let chunk = state.to_le_bytes();
        let count = (length - bytes.len()).min(chunk.len());
        bytes.extend_from_slice(&chunk[..count]);
    }
    bytes
}
fn idle(vault: &Vault, store: &dyn ObjectStore) -> TestResult {
    let original = vault.write_options()?;
    let mut immediate = original.clone();
    immediate.publisher.publish_window_ms = 0;
    vault.set_write_options(immediate)?;
    vault.flush_pending_records()?;
    let result = (|| {
        for _ in 0..64 {
            let r = VaultSyncEngine::new(vault, store).synchronize()?;
            if r.uploaded_packs == 0
                && r.uploaded_segments == 0
                && r.applied_segments == 0
                && r.waiting_for_content_segments == 0
                && !r.position_published
            {
                return Ok(());
            }
        }
        Err("not idle".into())
    })();
    vault.set_write_options(original)?;
    result
}
fn snapshot(
    path: &Path,
    metadata_only: bool,
) -> Result<BTreeMap<String, Vec<u8>>, Box<dyn std::error::Error>> {
    let store = DirectoryObjectStore::open(path, ObjectStoreLimits::default())?;
    let mut result = BTreeMap::new();
    let mut after = None;
    loop {
        let page = store.list("", after.as_deref(), 1000)?;
        for entry in page.entries {
            if metadata_only && entry.name.starts_with("p/") {
                continue;
            }
            let name = ObjectName::parse_checked(&entry.name)?;
            let Fetch::Found(bytes) = store.get(&name)? else {
                return Err("missing listed object".into());
            };
            result.insert(entry.name, bytes);
        }
        if page.next_after.is_none() {
            break;
        }
        after = page.next_after;
    }
    Ok(result)
}
fn selected_disk(f: &Fixture, path: &str) -> Result<usize, Box<dyn std::error::Error>> {
    let file = f.a.head(path)?.file;
    let placement =
        f.a.volume_placement(f.config.id, file)?
            .ok_or("missing file map")?;
    for (index, disk) in f.disks.iter().enumerate() {
        if read_volume_descriptor(&disk.path)?
            .is_some_and(|d| d.volume_id == placement.volume_ids[0])
        {
            return Ok(index);
        }
    }
    Err("chosen disk not found".into())
}
fn park(f: &Fixture, index: usize) -> std::io::Result<PathBuf> {
    let path = f.root.path().join(format!("parked-{index}"));
    std::fs::rename(&f.disks[index].path, &path)?;
    Ok(path)
}
#[test]
fn oversized_file_fails_before_remote_metadata_and_keeps_existing_plaintext() -> TestResult {
    let f = fixture(256 * 1024)?;
    f.a.write_file("stable", b"known-good")?;
    idle(&f.a, f.store.as_ref())?;
    let before = f
        .disks
        .iter()
        .map(|disk| snapshot(&disk.path, false))
        .collect::<Result<Vec<_>, _>>()?;
    f.a.write_file("oversized", &noise(256 * 1024))?;
    let mut length = 0u64;
    for unit in f.a.content_units("oversized")? {
        length +=
            f.a.get_cached_ciphertext(&unit)?
                .ok_or("uncached source unit")?
                .len() as u64;
    }
    let error = VaultSyncEngine::new(&f.a, f.store.as_ref())
        .synchronize()
        .err()
        .ok_or("whole file exceeds every disk")?
        .to_string();
    assert!(
        error.contains(&length.to_string()),
        "missing whole ciphertext length: {error}"
    );
    for (index, disk) in f.disks.iter().enumerate() {
        assert!(
            // The report shows paths in Debug form, which escapes Windows
            // separators.
            error.contains(&format!("{:?}", disk.path)),
            "missing disk availability: {error}"
        );
        assert_eq!(
            snapshot(&disk.path, false)?,
            before[index],
            "failed admission published metadata or content"
        );
    }
    assert_eq!(f.a.read_file("stable")?, b"known-good");
    assert_eq!(f.a.fsck(true)?.staged_reference_count, 0);
    Ok(())
}
#[test]
fn replacing_a_missing_target_carries_old_versions_before_acknowledging_new_content() -> TestResult
{
    let f = fixture(4 * 1024 * 1024)?;
    f.b.set_role(Role::Partial)?;
    f.a.write_file("history", &vec![11; 90 * 1024])?;
    idle(&f.a, f.store.as_ref())?;
    idle(&f.b, f.store.as_ref())?;
    register_store_content_source(&f.b, f.store.clone())?;
    let old = f.a.content_units("history")?;
    assert!(!old.is_empty());
    let index = selected_disk(&f, "history")?;
    park(&f, index)?;
    assert_eq!(f.b.read_file("history")?, vec![11; 90 * 1024]);
    f.a.write_file("history", &vec![22; 90 * 1024])?;
    idle(&f.a, f.store.as_ref())?;
    let mut units = old;
    units.extend(f.a.content_units("history")?);
    let locator = f.a.pack_locator_index()?;
    let mut complete = (1u64 << 6) - 1;
    for unit in units {
        let locations = locator.locate(&unit)?;
        let mut mask = 0u64;
        for (n, disk) in f
            .disks
            .iter()
            .enumerate()
            .filter(|(_, disk)| disk.path.is_dir())
        {
            let directory = DirectoryObjectStore::open(&disk.path, ObjectStoreLimits::default())?;
            if locations
                .iter()
                .any(|location| matches!(directory.get(&location.pack), Ok(Fetch::Found(_))))
            {
                mask |= 1 << n;
            }
        }
        complete &= mask;
    }
    assert!(
        complete.count_ones() >= 2,
        "new store acknowledgement lacks complete old history replicas: {complete:06b}"
    );
    assert_eq!(f.a.fsck(true)?.staged_reference_count, 0);
    Ok(())
}
#[test]
fn one_online_disk_refuses_upload_without_mutating_existing_objects() -> TestResult {
    let f = fixture(4 * 1024 * 1024)?;
    f.a.write_file("stable", b"stable")?;
    idle(&f.a, f.store.as_ref())?;
    let keep = selected_disk(&f, "stable")?;
    for n in 0..6 {
        if n != keep {
            park(&f, n)?;
        }
    }
    let before = snapshot(&f.disks[keep].path, false)?;
    f.a.write_file("pending", b"new local durable body")?;
    assert!(
        VaultSyncEngine::new(&f.a, f.store.as_ref())
            .synchronize()
            .is_err()
    );
    assert_eq!(snapshot(&f.disks[keep].path, false)?, before);
    assert_eq!(f.a.read_file("stable")?, b"stable");
    assert_eq!(f.a.fsck(true)?.staged_reference_count, 0);
    Ok(())
}
#[test]
fn returning_disk_is_reconciled_after_successful_degraded_writes() -> TestResult {
    let f = fixture(4 * 1024 * 1024)?;
    f.a.write_file("before", b"before")?;
    idle(&f.a, f.store.as_ref())?;
    let index = selected_disk(&f, "before")?;
    let parked = park(&f, index)?;
    f.a.write_file("during", b"written with five online disks")?;
    idle(&f.a, f.store.as_ref())?;
    std::fs::rename(parked, &f.disks[index].path)?;
    idle(&f.a, f.store.as_ref())?;
    let expected = snapshot(&f.disks[(index + 1) % 6].path, true)?;
    assert_eq!(
        snapshot(&f.disks[index].path, true)?,
        expected,
        "returning volume lacks replicated metadata"
    );
    Ok(())
}

#[test]
fn reopening_with_an_empty_mountpoint_rechecks_old_content_without_creating_a_disk() -> TestResult {
    let f = fixture(4 * 1024 * 1024)?;
    f.a.write_file("history", b"all retained history must be checked again")?;
    idle(&f.a, f.store.as_ref())?;
    let index = selected_disk(&f, "history")?;
    park(&f, index)?;
    std::fs::create_dir(&f.disks[index].path)?;
    let Fixture {
        root,
        a,
        b,
        disks,
        config,
        store,
    } = f;
    a.close()?;
    drop(store);
    let a = Vault::open(root.path().join("a"), "pw")?;
    let store = open_store_for_vault(&a, &config.location)?;
    idle(&a, store.as_ref())?;
    let locator = a.pack_locator_index()?;
    let mut complete = (1u64 << 6) - 1;
    for hash in a.content_units("history")? {
        let locations = locator.locate(&hash)?;
        let mut mask = 0u64;
        for (n, disk) in disks.iter().enumerate().filter(|(n, _)| *n != index) {
            let directory = DirectoryObjectStore::open(&disk.path, ObjectStoreLimits::default())?;
            if locations
                .iter()
                .any(|location| matches!(directory.get(&location.pack), Ok(Fetch::Found(_))))
            {
                mask |= 1 << n;
            }
        }
        complete &= mask;
    }
    assert!(
        complete.count_ones() >= 2,
        "reopened store trusted an obsolete content cursor: {complete:06b}"
    );
    assert_eq!(
        std::fs::read_dir(&disks[index].path)?.count(),
        0,
        "absent volume mountpoint was populated"
    );
    assert_eq!(a.fsck(true)?.staged_reference_count, 0);
    drop(b);
    Ok(())
}

#[test]
fn pending_frozen_pack_recovers_after_a_selected_disk_disappears() -> TestResult {
    let f = fixture(4 * 1024 * 1024)?;
    f.a.write_file("history", b"old version")?;
    idle(&f.a, f.store.as_ref())?;
    f.a.write_file("history", b"new version prepared before a disk disappeared")?;
    while f.a.flush_remote_pack(true)?.is_some() {}
    assert!(
        !f.a.pending_remote_packs_for_store(f.config.id, 8)?
            .is_empty()
    );
    let index = selected_disk(&f, "history")?;
    park(&f, index)?;
    idle(&f.a, f.store.as_ref())?;
    assert!(
        f.a.pending_remote_packs_for_store(f.config.id, 8)?
            .is_empty()
    );
    assert_eq!(
        f.a.read_file("history")?,
        b"new version prepared before a disk disappeared"
    );
    assert_eq!(f.a.fsck(true)?.staged_reference_count, 0);
    Ok(())
}

#[test]
fn published_retry_spool_can_move_without_abandoning_the_shared_slot() -> TestResult {
    let f = fixture(4 * 1024 * 1024)?;
    f.a.write_file("history", b"old version")?;
    idle(&f.a, f.store.as_ref())?;
    f.a.write_file(
        "history",
        b"published pack interrupted before local completion",
    )?;
    let placement =
        f.a.volume_placement(f.config.id, f.a.head("history")?.file)?
            .ok_or("no placement")?;
    let mut prepared = Vec::new();
    while let Some(pack) = f.a.flush_remote_pack(true)? {
        prepared.push(pack);
    }
    assert!(!prepared.is_empty());
    for pack in &prepared {
        let bytes = f.a.prepared_remote_pack_bytes(pack)?;
        f.store
            .put_prepared_pack(pack, Some(&placement), &mut bytes.as_slice())?;
        f.a.publish_pack_slot(pack.prepared, vec![pack.locator.clone()])?;
    }
    let index = selected_disk(&f, "history")?;
    park(&f, index)?;
    // The upload retries under the original publication after a replica is lost.
    VaultSyncEngine::new(&f.a, f.store.as_ref()).synchronize()?;
    idle(&f.a, f.store.as_ref())?;
    for pack in &prepared {
        assert!(f.a.pack_slot_publication(pack.prepared.pack_id)?.is_some());
    }
    assert!(
        f.a.pending_remote_packs_for_store(f.config.id, 8)?
            .is_empty()
    );
    assert_eq!(f.a.fsck(true)?.staged_reference_count, 0);
    Ok(())
}

#[test]
fn default_self_described_roots_reconcile_after_degraded_writes() -> TestResult {
    let f = fixture(64 * 1024 * 1024)?;
    for disk in &f.disks {
        cipherfs::sync::describe_directory_store(&disk.path)?;
    }
    let helper = std::fs::read(f.disks[0].path.join("recover.py"))?;
    f.a.write_file("described-before", b"normal CLI setup")?;
    idle(&f.a, f.store.as_ref())?;
    let absent = park(&f, 0)?;
    f.a.write_file(
        "described-degraded",
        b"returning metadata must skip public helpers",
    )?;
    idle(&f.a, f.store.as_ref())?;
    std::fs::rename(absent, &f.disks[0].path)?;
    idle(&f.a, f.store.as_ref())?;
    assert_eq!(
        snapshot(&f.disks[0].path, true)?,
        snapshot(&f.disks[1].path, true)?
    );
    assert_eq!(std::fs::read(f.disks[0].path.join("recover.py"))?, helper);
    assert_eq!(f.a.fsck(true)?.staged_reference_count, 0);
    Ok(())
}

#[test]
fn a_pack_prepared_before_copies_rose_keeps_its_identity() -> TestResult {
    let f = fixture(4 * 1024 * 1024)?;
    f.a.write_file("history", b"old version")?;
    idle(&f.a, f.store.as_ref())?;
    f.a.write_file("history", b"new version prepared under the old copy count")?;
    let placement =
        f.a.volume_placement(f.config.id, f.a.head("history")?.file)?
            .ok_or("no placement")?;
    let pack = f.a.flush_remote_pack(true)?.ok_or("missing sealed pack")?;
    // Replica count is chosen after the pack has been sealed.
    let copies = u8::try_from(placement.volume_ids.len() + 1)?;
    assert!(cipherfs::sync::volumes::set_volume_copies(&f.a, f.config.id, copies)?.complete);
    let config =
        f.a.stores()?
            .into_iter()
            .find(|config| config.id == f.config.id)
            .ok_or("missing config")?;
    let store = cipherfs::sync::open_store_for_vault(&f.a, &config.location)?;
    idle(&f.a, store.as_ref())?;
    assert!(
        f.a.pending_remote_packs_for_store(f.config.id, 8)?
            .is_empty()
    );
    assert!(f.a.store_has_pack(&f.config.id, &pack.locator.pack)?);
    let replaced =
        f.a.volume_placement(f.config.id, f.a.head("history")?.file)?
            .ok_or("no placement")?;
    assert_eq!(replaced.volume_ids.len(), usize::from(copies));
    assert_eq!(
        f.a.read_file("history")?,
        b"new version prepared under the old copy count"
    );
    assert_eq!(f.a.fsck(true)?.staged_reference_count, 0);
    Ok(())
}
