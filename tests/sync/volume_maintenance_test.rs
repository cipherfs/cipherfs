use cipherfs::core::{
    Vault,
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

#[cfg(unix)]
#[test]
fn volume_forget_journal_has_frozen_inputs_for_both_phases() -> TestResult {
    use cipherfs::core::{
        StoreId,
        index::VaultId,
        storage::{
            StoreLocation,
            volume_descriptor::{VolumeDescriptor, VolumeMember},
        },
    };
    let vault_id = VaultId([1; 16]);
    let store_id = StoreId([2; 16]);
    let target_id = StoreId([3; 16]);
    let remaining_id = StoreId([4; 16]);
    let old_descriptor = VolumeDescriptor::new(
        vault_id,
        store_id,
        target_id,
        vec![
            VolumeMember {
                volume_id: target_id,
                detached: true,
            },
            VolumeMember {
                volume_id: remaining_id,
                detached: false,
            },
        ],
        1,
        100,
    );
    let new_descriptor = VolumeDescriptor::new(
        vault_id,
        store_id,
        remaining_id,
        vec![VolumeMember {
            volume_id: remaining_id,
            detached: false,
        }],
        1,
        101,
    );
    let mut forgotten = VolumeConfig::new(PathBuf::from("/old"));
    forgotten.detached = true;
    let remaining = VolumeConfig::new(PathBuf::from("/new"));
    let old_config = StoreConfig::new(
        store_id,
        StoreLocation::Volumes {
            volumes: vec![forgotten, remaining.clone()],
            copies: 1,
        },
    );
    let new_config = StoreConfig::new(
        store_id,
        StoreLocation::Volumes {
            volumes: vec![remaining],
            copies: 1,
        },
    );
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/sync/fixtures");
    let output = std::env::var_os("CIPHERFS_WRITE_VOLUME_FORGET_FIXTURES").map(PathBuf::from);
    if let Some(path) = &output {
        std::fs::create_dir(path)?;
    }
    for (phase, fixture) in [
        (0, "volume-forget-publication-pending.hex"),
        (1, "volume-forget-cleanup-pending.hex"),
    ] {
        let encoded = cipherfs::sync::volumes::encode_volume_forget_intent_for_testing(
            vault_id,
            store_id,
            target_id,
            PathBuf::from("/old"),
            old_descriptor.clone(),
            new_descriptor.clone(),
            old_config.clone(),
            new_config.clone(),
            phase,
        )?;
        if let Some(path) = &output {
            std::fs::write(path.join(fixture), format!("{}\n", hex::encode(encoded)))?;
            continue;
        }
        assert_eq!(
            hex::encode(encoded),
            std::fs::read_to_string(directory.join(fixture))?.trim(),
            "frozen volume-forget phase {phase}"
        );
    }
    Ok(())
}

#[test]
fn malformed_or_mismatched_volume_forget_intents_fail_explicitly() -> TestResult {
    let f = fixture(8 * 1024 * 1024)?;
    f.a.set_volume_forget_intent(f.config.id, &[0xff])?;
    assert!(cipherfs::sync::volumes::resume_forget_intent(&f.a, f.config.id).is_err());
    assert!(f.a.volume_forget_intent(f.config.id)?.is_some());

    let fixture_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/sync/fixtures/volume-forget-publication-pending.hex");
    let bytes = hex::decode(std::fs::read_to_string(fixture_path)?.trim())?;
    f.a.set_volume_forget_intent(f.config.id, &bytes)?;
    assert!(cipherfs::sync::volumes::resume_forget_intent(&f.a, f.config.id).is_err());
    assert!(f.a.volume_forget_intent(f.config.id)?.is_some());
    Ok(())
}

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

#[test]
fn drained_volume_can_be_forgotten_without_reusing_its_identity() -> TestResult {
    let f = fixture(8 * 1024 * 1024)?;
    f.a.write_file("retained", b"unchanged old media")?;
    idle(&f.a, f.store.as_ref())?;
    let old = read_volume_descriptor(&f.disks[0].path)?.ok_or("missing old descriptor")?;
    let objects = snapshot(&f.disks[0].path, false)?;
    assert!(cipherfs::sync::volumes::drain_volume(&f.a, f.config.id, old.volume_id)?.complete);
    let drained = read_volume_descriptor(&f.disks[0].path)?.ok_or("missing drained descriptor")?;
    assert!(
        cipherfs::sync::volumes::forget_detached_volume(&f.a, f.config.id, old.volume_id)?.complete
    );
    let current =
        f.a.stores()?
            .into_iter()
            .find(|entry| entry.id == f.config.id)
            .ok_or("missing current store")?;
    let cipherfs::core::storage::StoreLocation::Volumes { volumes, .. } = &current.location else {
        return Err("store is no longer a volume group".into());
    };
    assert_eq!(volumes.len(), 5);
    let newest = read_volume_descriptor(&f.disks[1].path)?.ok_or("missing new descriptor")?;
    assert!(
        !newest
            .volumes
            .iter()
            .any(|member| member.volume_id == old.volume_id)
    );
    assert_eq!(read_volume_descriptor(&f.disks[0].path)?, Some(drained));
    let retained = snapshot(&f.disks[0].path, false)?;
    for (name, bytes) in objects {
        assert_eq!(retained.get(&name), Some(&bytes));
    }
    assert!(cipherfs::sync::volumes::add_volume(&f.a, f.config.id, f.disks[0].clone()).is_err());
    assert!(f.a.volume_forget_intent(f.config.id)?.is_none());
    Ok(())
}

#[test]
fn forgetting_resumes_across_descriptor_and_config_interruptions() -> TestResult {
    for phase in 0..3 {
        let f = fixture(8 * 1024 * 1024)?;
        let target = read_volume_descriptor(&f.disks[0].path)?.ok_or("missing target")?;
        assert!(
            cipherfs::sync::volumes::drain_volume(&f.a, f.config.id, target.volume_id)?.complete
        );
        let old_config =
            f.a.stores()?
                .into_iter()
                .find(|entry| entry.id == f.config.id)
                .ok_or("missing config")?;
        let old_descriptor =
            read_volume_descriptor(&f.disks[1].path)?.ok_or("missing descriptor")?;
        let mut new_descriptor = old_descriptor.clone();
        new_descriptor
            .volumes
            .retain(|member| member.volume_id != target.volume_id);
        new_descriptor.written_at_epoch_ms += 1;
        let mut new_config = old_config.clone();
        let cipherfs::core::storage::StoreLocation::Volumes { volumes, .. } =
            &mut new_config.location
        else {
            return Err("store is no longer a volume group".into());
        };
        volumes.retain(|volume| volume.path != f.disks[0].path);
        let intent = cipherfs::sync::volumes::encode_volume_forget_intent_for_testing(
            f.a.vault_id()?,
            f.config.id,
            target.volume_id,
            f.disks[0].path.clone(),
            old_descriptor.clone(),
            new_descriptor.clone(),
            old_config.clone(),
            new_config.clone(),
            if phase == 2 { 1 } else { 0 },
        )?;
        f.a.set_volume_forget_intent(f.config.id, &intent)?;
        if phase >= 1 {
            std::fs::write(
                &f.disks[1].path.join("cipherfs-volume.json"),
                new_descriptor.to_bytes()?,
            )?;
        }
        if phase == 2 {
            f.a.add_store(new_config.clone())?;
        }
        let current_config = if phase == 2 { &new_config } else { &old_config };
        let _store = open_store_for_vault(&f.a, &current_config.location)?;
        assert!(f.a.volume_forget_intent(f.config.id)?.is_none());
        let current =
            f.a.stores()?
                .into_iter()
                .find(|entry| entry.id == f.config.id)
                .ok_or("missing resumed config")?;
        assert_eq!(current.location, new_config.location);
        for disk in &f.disks[1..] {
            let descriptor =
                read_volume_descriptor(&disk.path)?.ok_or("missing resumed descriptor")?;
            assert!(
                !descriptor
                    .volumes
                    .iter()
                    .any(|member| member.volume_id == target.volume_id)
            );
        }
    }
    Ok(())
}

#[test]
fn repeated_disk_replacement_does_not_consume_a_lifetime_member_limit() -> TestResult {
    let root = tempfile::tempdir()?;
    let path = root.path().canonicalize()?;
    let vault = Vault::create(path.join("vault"), "pw")?;
    let mut disks = Vec::new();
    for number in 0..2 {
        let disk = path.join(format!("disk-{number}"));
        std::fs::create_dir(&disk)?;
        disks.push(VolumeConfig::new(disk));
    }
    let config = add_volume_store(
        &vault,
        disks.clone(),
        1,
        cipherfs::core::ObjectNameEncoding::CURRENT,
    )?;
    for number in 2..67 {
        let retired = read_volume_descriptor(&disks[0].path)?.ok_or("missing active disk")?;
        let next_path = path.join(format!("disk-{number}"));
        std::fs::create_dir(&next_path)?;
        let next = VolumeConfig::new(next_path);
        assert!(cipherfs::sync::volumes::add_volume(&vault, config.id, next.clone())?.complete);
        assert!(
            cipherfs::sync::volumes::drain_volume(&vault, config.id, retired.volume_id)?.complete
        );
        assert!(
            cipherfs::sync::volumes::forget_detached_volume(&vault, config.id, retired.volume_id)?
                .complete
        );
        disks.remove(0);
        disks.push(next);
        let current = read_volume_descriptor(&disks[0].path)?.ok_or("missing current topology")?;
        assert_eq!(current.volumes.len(), 2);
    }
    Ok(())
}
fn park(f: &Fixture, index: usize) -> std::io::Result<PathBuf> {
    let path = f.root.path().join(format!("parked-{index}"));
    std::fs::rename(&f.disks[index].path, &path)?;
    Ok(path)
}

#[test]
fn add_change_copies_drain_and_rebuild_preserve_every_existing_object() -> TestResult {
    let f = fixture(8 * 1024 * 1024)?;
    f.a.write_file("history", b"old retained body")?;
    idle(&f.a, f.store.as_ref())?;
    f.a.write_file("history", &noise(64 * 1024))?;
    f.a.write_file("other", b"other body")?;
    idle(&f.a, f.store.as_ref())?;
    let before = f
        .disks
        .iter()
        .map(|disk| snapshot(&disk.path, false))
        .collect::<Result<Vec<_>, _>>()?;
    let path = f.root.path().join("added");
    std::fs::create_dir(&path)?;
    let disk = VolumeConfig::new(path);
    cipherfs::sync::volumes::set_volume_capacity_for_testing(&disk.path, Some(8 * 1024 * 1024))?;
    assert!(cipherfs::sync::volumes::add_volume(&f.a, f.config.id, disk)?.complete);
    assert!(cipherfs::sync::volumes::set_volume_copies(&f.a, f.config.id, 3)?.complete);
    let status = cipherfs::sync::volumes::volume_status(&f.a, f.config.id)?;
    let selected =
        f.a.volume_placement(f.config.id, f.a.head("history")?.file)?
            .ok_or("missing placement")?;
    assert_eq!(selected.volume_ids.len(), 3);
    let drain = selected.volume_ids[0];
    assert!(cipherfs::sync::volumes::drain_volume(&f.a, f.config.id, drain)?.complete);
    let expected =
        f.a.volume_placement(f.config.id, f.a.head("history")?.file)?
            .ok_or("missing placement")?;
    assert!(!expected.volume_ids.contains(&drain));
    assert_eq!(expected.volume_ids.len(), 3);
    f.a.clear_volume_placements(f.config.id)?;
    assert!(cipherfs::sync::volumes::rebuild_volume_map(&f.a, f.config.id)?.complete);
    assert_eq!(
        f.a.volume_placement(f.config.id, f.a.head("history")?.file)?,
        Some(expected)
    );
    for (n, disk) in f.disks.iter().enumerate() {
        let after = snapshot(&disk.path, false)?;
        for (name, bytes) in &before[n] {
            assert!(
                after.get(name) == Some(bytes),
                "maintenance removed or replaced {name}"
            );
        }
    }
    let latest =
        f.a.stores()?
            .into_iter()
            .find(|config| config.id == f.config.id)
            .ok_or("missing config")?;
    let reader = open_store_for_vault(&f.b, &latest.location)?;
    register_store_content_source(&f.b, reader.clone())?;
    idle(&f.b, reader.as_ref())?;
    assert_eq!(f.b.read_file("history")?, noise(64 * 1024));
    assert_eq!(f.b.read_file("other")?, b"other body");
    assert_eq!(f.b.fsck(true)?.staged_reference_count, 0);
    assert_eq!(status.len(), 7);
    assert_eq!(f.a.fsck(true)?.staged_reference_count, 0);
    Ok(())
}

#[test]
fn repair_reports_missing_paths_and_normal_full_sync_repushes_old_history() -> TestResult {
    let f = fixture(8 * 1024 * 1024)?;
    f.a.write_file(
        "lost-body",
        b"must be restored despite the old content cursor",
    )?;
    idle(&f.a, f.store.as_ref())?;
    let locations =
        f.a.pack_locator_index()?
            .locate(&f.a.content_units("lost-body")?[0])?;
    for disk in &f.disks {
        for location in &locations {
            let p = disk.path.join(location.pack.to_string());
            if p.exists() {
                std::fs::remove_file(p)?;
            }
        }
    }
    let report = cipherfs::sync::volumes::repair_volume_store(&f.a, f.config.id)?;
    assert!(!report.complete);
    assert!(report.missing_paths.iter().any(|path| path == "lost-body"));
    let store = cipherfs::sync::open_store_for_vault(
        &f.a,
        &f.a.stores()?
            .into_iter()
            .find(|c| c.id == f.config.id)
            .ok_or("missing config")?
            .location,
    )?;
    idle(&f.a, store.as_ref())?;
    assert!(cipherfs::sync::volumes::repair_volume_store(&f.a, f.config.id)?.complete);
    assert_eq!(f.a.fsck(true)?.staged_reference_count, 0);
    Ok(())
}

#[test]
fn corrupted_replica_is_refused_without_overwriting_or_deleting_it() -> TestResult {
    let f = fixture(8 * 1024 * 1024)?;
    f.a.write_file(
        "corrupt-body",
        b"never overwrite a damaged immutable object",
    )?;
    idle(&f.a, f.store.as_ref())?;
    let index = selected_disk(&f, "corrupt-body")?;
    let locations =
        f.a.pack_locator_index()?
            .locate(&f.a.content_units("corrupt-body")?[0])?;
    let path = locations
        .iter()
        .map(|l| f.disks[index].path.join(l.pack.to_string()))
        .find(|p| p.exists())
        .ok_or("missing selected pack")?;
    let mut damaged = std::fs::read(&path)?;
    damaged[0] ^= 1;
    std::fs::write(&path, &damaged)?;
    let error = cipherfs::sync::volumes::repair_volume_store(&f.a, f.config.id)
        .err()
        .ok_or("corrupt repair must fail")?
        .to_string();
    assert!(
        error.contains(path.to_str().ok_or("non-UTF8 path")?),
        "corrupt physical path not reported: {error}"
    );
    assert_eq!(std::fs::read(path)?, damaged);
    Ok(())
}

#[test]
fn draining_the_only_copy_reads_the_source_before_detaching_it() -> TestResult {
    let f = fixture(8 * 1024 * 1024)?;
    f.a.write_file("only-copy", &noise(96 * 1024))?;
    idle(&f.a, f.store.as_ref())?;
    assert!(cipherfs::sync::volumes::set_volume_copies(&f.a, f.config.id, 1)?.complete);
    let selected =
        f.a.volume_placement(f.config.id, f.a.head("only-copy")?.file)?
            .ok_or("no map")?;
    let target = selected.volume_ids[0];
    // Remove the extra obsolete physical copy to exercise one real source.
    let locations =
        f.a.pack_locator_index()?
            .locate(&f.a.content_units("only-copy")?[0])?;
    for disk in &f.disks {
        if read_volume_descriptor(&disk.path)?.is_some_and(|d| d.volume_id != target) {
            for location in &locations {
                let p = disk.path.join(location.pack.to_string());
                if p.exists() {
                    std::fs::remove_file(p)?;
                }
            }
        }
    }
    let report = cipherfs::sync::volumes::drain_volume(&f.a, f.config.id, target)?;
    assert!(report.complete);
    let map =
        f.a.volume_placement(f.config.id, f.a.head("only-copy")?.file)?
            .ok_or("no replacement")?;
    assert_eq!(map.volume_ids.len(), 1);
    assert!(!map.volume_ids.contains(&target));
    assert_eq!(f.a.fsck(true)?.staged_reference_count, 0);
    Ok(())
}

#[test]
fn an_absent_volume_can_be_detached_using_its_encrypted_local_identity() -> TestResult {
    let f = fixture(8 * 1024 * 1024)?;
    f.a.write_file("offline-drain", b"complete remaining copies")?;
    idle(&f.a, f.store.as_ref())?;
    let index = selected_disk(&f, "offline-drain")?;
    let descriptor = read_volume_descriptor(&f.disks[index].path)?.ok_or("missing descriptor")?;
    let parked = park(&f, index)?;
    assert!(
        cipherfs::sync::volumes::drain_volume(&f.a, f.config.id, descriptor.volume_id)?.complete
    );
    let config =
        f.a.stores()?
            .into_iter()
            .find(|c| c.id == f.config.id)
            .ok_or("missing config")?;
    let cipherfs::core::storage::StoreLocation::Volumes { volumes, .. } = &config.location else {
        return Err("not volumes".into());
    };
    assert!(
        volumes
            .iter()
            .any(|disk| disk.path == f.disks[index].path && disk.detached)
    );
    std::fs::rename(parked, &f.disks[index].path)?;
    let store = open_store_for_vault(&f.a, &config.location)?;
    idle(&f.a, store.as_ref())?;
    assert!(
        !f.a.volume_placement(f.config.id, f.a.head("offline-drain")?.file)?
            .ok_or("missing map")?
            .volume_ids
            .contains(&descriptor.volume_id)
    );
    Ok(())
}

#[test]
fn decreasing_copies_has_the_same_map_after_cache_loss_even_with_obsolete_replicas() -> TestResult {
    let f = fixture(8 * 1024 * 1024)?;
    f.a.write_file("rebuild-stability", &noise(48 * 1024))?;
    idle(&f.a, f.store.as_ref())?;
    assert!(cipherfs::sync::volumes::set_volume_copies(&f.a, f.config.id, 3)?.complete);
    let file = f.a.head("rebuild-stability")?.file;
    let old = f.a.volume_placement(f.config.id, file)?.ok_or("no map")?;
    let first = old.volume_ids[0];
    let path = f
        .disks
        .iter()
        .find(|disk| {
            read_volume_descriptor(&disk.path)
                .ok()
                .flatten()
                .is_some_and(|d| d.volume_id == first)
        })
        .ok_or("volume not found")?
        .path
        .join(".unrelated-capacity-consumer");
    std::fs::write(path, vec![0; 64 * 1024])?;
    let report = cipherfs::sync::volumes::set_volume_copies(&f.a, f.config.id, 1)?;
    assert!(report.complete);
    assert_eq!(report.obsolete_physical_packs_count, 2);
    let expected =
        f.a.volume_placement(f.config.id, file)?
            .ok_or("no smaller placement")?;
    assert_eq!(expected.volume_ids.len(), 1);
    f.a.clear_volume_placements(f.config.id)?;
    assert!(cipherfs::sync::volumes::rebuild_volume_map(&f.a, f.config.id)?.complete);
    assert_eq!(
        f.a.volume_placement(f.config.id, file)?,
        Some(expected),
        "cache reconstruction chose a different complete replica set"
    );
    Ok(())
}

#[test]
fn another_device_reselects_its_old_cache_after_a_volume_is_detached() -> TestResult {
    let f = fixture(8 * 1024 * 1024)?;
    f.a.write_file(
        "cached-before-drain",
        b"both devices knew the old placement",
    )?;
    idle(&f.a, f.store.as_ref())?;
    f.b.add_store(f.config.clone())?;
    register_store_content_source(&f.b, f.store.clone())?;
    idle(&f.b, f.store.as_ref())?;
    assert_eq!(
        f.b.read_file("cached-before-drain")?,
        b"both devices knew the old placement"
    );
    let file = f.a.head("cached-before-drain")?.file;
    let old =
        f.b.volume_placement(f.config.id, file)?
            .ok_or("reader cache absent")?;
    let detached = old.volume_ids[0];
    assert!(cipherfs::sync::volumes::drain_volume(&f.a, f.config.id, detached)?.complete);
    let store = open_store_for_vault(&f.b, &f.config.location)?;
    register_store_content_source(&f.b, store.clone())?;
    idle(&f.b, store.as_ref())?;
    let new =
        f.b.volume_placement(f.config.id, file)?
            .ok_or("reader map absent after drain")?;
    assert!(!new.volume_ids.contains(&detached));
    assert_eq!(new.volume_ids.len(), 2);
    assert_eq!(f.b.fsck(true)?.staged_reference_count, 0);
    Ok(())
}

#[test]
fn returning_volume_receives_the_latest_topology_during_normal_sync() -> TestResult {
    let f = fixture(8 * 1024 * 1024)?;
    f.a.write_file("returning-topology", b"retained complete body")?;
    idle(&f.a, f.store.as_ref())?;
    let index = selected_disk(&f, "returning-topology")?;
    let parked = park(&f, index)?;
    assert!(cipherfs::sync::volumes::set_volume_copies(&f.a, f.config.id, 1)?.complete);
    std::fs::rename(parked, &f.disks[index].path)?;
    assert_eq!(
        read_volume_descriptor(&f.disks[index].path)?
            .ok_or("missing old descriptor")?
            .copies,
        2
    );
    let config =
        f.a.stores()?
            .into_iter()
            .find(|config| config.id == f.config.id)
            .ok_or("missing config")?;
    let store = open_store_for_vault(&f.a, &config.location)?;
    idle(&f.a, store.as_ref())?;
    let latest =
        read_volume_descriptor(&f.disks[index].path)?.ok_or("missing repaired descriptor")?;
    assert_eq!(latest.copies, 1);
    for disk in &f.disks {
        let other = read_volume_descriptor(&disk.path)?.ok_or("missing peer descriptor")?;
        assert_eq!(other.written_at_epoch_ms, latest.written_at_epoch_ms);
        assert_eq!(other.volumes, latest.volumes);
    }
    Ok(())
}

#[test]
fn an_open_transport_follows_local_volume_changes_without_restarting_the_owner() -> TestResult {
    let f = fixture(8 * 1024 * 1024)?;
    f.a.write_file("before-live-add", b"old body")?;
    idle(&f.a, f.store.as_ref())?;
    let root = f.root.path().join("live-added");
    std::fs::create_dir(&root)?;
    let volume = VolumeConfig::new(root.clone());
    cipherfs::sync::volumes::set_volume_capacity_for_testing(&volume.path, Some(8 * 1024 * 1024))?;
    assert!(cipherfs::sync::volumes::add_volume(&f.a, f.config.id, volume)?.complete);
    f.a.write_file(
        "after-live-add",
        b"normal background transport must include the added disk",
    )?;
    idle(&f.a, f.store.as_ref())?;
    assert!(
        snapshot(&root, true)? == snapshot(&f.disks[0].path, true)?,
        "existing transport omitted the new online volume metadata"
    );
    Ok(())
}

#[test]
fn configured_background_transport_survives_all_disks_offline_at_startup() -> TestResult {
    let f = fixture(8 * 1024 * 1024)?;
    f.a.write_file("return-after-startup", b"body retained on Full")?;
    idle(&f.a, f.store.as_ref())?;
    let mut parked = Vec::new();
    for n in 0..6 {
        parked.push(park(&f, n)?);
    }
    let targets = cipherfs::sync::configured_background_stores(&f.a)?;
    assert_eq!(
        targets.len(),
        1,
        "offline configured group disappeared from retry set"
    );
    assert!(
        VaultSyncEngine::new(&f.a, targets[0].store.as_ref())
            .synchronize()
            .is_err()
    );
    std::fs::rename(&parked[0], &f.disks[0].path)?;
    std::fs::rename(&parked[1], &f.disks[1].path)?;
    idle(&f.a, targets[0].store.as_ref())?;
    assert_eq!(f.a.fsck(true)?.staged_reference_count, 0);
    Ok(())
}

#[test]
fn an_existing_directory_transport_follows_conversion_and_later_volume_growth() -> TestResult {
    use cipherfs::core::storage::StoreLocation;
    let root = tempfile::tempdir()?;
    let a = Vault::create(root.path().join("vault"), "pw")?;
    let first = root.path().join("disk-a");
    std::fs::create_dir(&first)?;
    let directory = DirectoryObjectStore::open(&first, ObjectStoreLimits::default())?;
    let id = VaultSyncEngine::new(&a, &directory).store_id()?;
    let config = StoreConfig {
        creation_layout: None,
        id,
        location: StoreLocation::Directory {
            path: first.clone(),
            cloud_folder: false,
        },
        name_encoding: cipherfs::core::ObjectNameEncoding::CURRENT,
        credential_ref: None,
    };
    a.add_store(config.clone())?;
    let live = open_store_for_vault(&a, &config.location)?;
    let disposable = ObjectName::Pack {
        owner: cipherfs::core::DeviceId([37; 32]),
        slot: 1,
        hash: *blake3::hash(b"obsolete-directory-object").as_bytes(),
        len: 25,
    };
    live.put(&disposable, &mut &b"obsolete-directory-object"[..])?;
    live.delete(&disposable)?;
    assert_eq!(live.get(&disposable)?, Fetch::NotArrived);
    a.write_file("before-convert", b"existing immutable directory body")?;
    idle(&a, live.as_ref())?;
    cipherfs::sync::volumes::convert_directory_store(&a, id)?;
    live.put(&disposable, &mut &b"obsolete-directory-object"[..])?;
    live.delete(&disposable)?;
    assert_eq!(live.get(&disposable)?, Fetch::NotArrived);
    let converted = a
        .stores()?
        .into_iter()
        .find(|config| config.id == id)
        .ok_or("missing converted config")?;
    let StoreLocation::Volumes { volumes, .. } = &converted.location else {
        return Err("not converted".into());
    };
    cipherfs::sync::volumes::set_volume_capacity_for_testing(
        &volumes[0].path,
        Some(8 * 1024 * 1024),
    )?;
    a.add_store(converted)?;
    let second = root.path().join("disk-b");
    std::fs::create_dir(&second)?;
    let added = VolumeConfig::new(second.clone());
    cipherfs::sync::volumes::set_volume_capacity_for_testing(&added.path, Some(8 * 1024 * 1024))?;
    assert!(cipherfs::sync::volumes::add_volume(&a, id, added)?.complete);
    assert!(cipherfs::sync::volumes::set_volume_copies(&a, id, 2)?.complete);
    a.write_file(
        "after-convert",
        b"the already open owner transport must now use both volumes",
    )?;
    idle(&a, live.as_ref())?;
    assert!(
        snapshot(&first, true)? == snapshot(&second, true)?,
        "converted owner transport still wrote only the original directory"
    );
    assert_eq!(live.volume_store_id(), Some(id));
    assert_eq!(a.fsck(true)?.staged_reference_count, 0);
    Ok(())
}

#[test]
fn a_sealed_staging_pack_is_transferred_to_the_volume_store() -> TestResult {
    let f = fixture(8 * 1024 * 1024)?;
    f.a.write_file("staged", b"sealed before any store chose a route")?;
    let pack = f.a.flush_remote_pack(true)?.ok_or("missing sealed pack")?;
    let bytes = f.a.prepared_remote_pack_bytes(&pack)?;
    assert!(
        !f.a.pending_remote_packs_for_store(f.config.id, 8)?
            .is_empty()
    );
    idle(&f.a, f.store.as_ref())?;
    assert!(
        f.a.pending_remote_packs_for_store(f.config.id, 8)?
            .is_empty()
    );
    assert_eq!(f.store.get(&pack.locator.pack)?, Fetch::Found(bytes));
    assert_eq!(f.a.fsck(true)?.staged_reference_count, 0);
    Ok(())
}

#[test]
fn placement_rebuild_does_not_repair_or_mutate_remote_objects() -> TestResult {
    let f = fixture(8 * 1024 * 1024)?;
    f.a.write_file("local-map-only", b"verified replicas already exist")?;
    idle(&f.a, f.store.as_ref())?;
    // The index of a local disk lives in an appendable tail file.
    let disk = DirectoryObjectStore::open(&f.disks[0].path, ObjectStoreLimits::default())?;
    let tail = disk
        .list_index_tails()?
        .into_iter()
        .next()
        .ok_or("missing metadata fixture")?;
    let tail_path = f.disks[0]
        .path
        .join(ObjectName::index_tail_path(&tail.device, tail.first_seq));
    std::fs::remove_file(&tail_path)?;
    let before = f
        .disks
        .iter()
        .map(|disk| snapshot(&disk.path, false))
        .collect::<Result<Vec<_>, _>>()?;
    f.a.clear_volume_placements(f.config.id)?;
    let report = cipherfs::sync::volumes::rebuild_volume_map(&f.a, f.config.id)?;
    assert!(report.complete);
    assert_eq!(report.copied_packs_count, 0);
    for (n, disk) in f.disks.iter().enumerate() {
        assert!(
            snapshot(&disk.path, false)? == before[n],
            "map reconstruction changed remote objects"
        );
    }
    assert!(!tail_path.exists(), "map reconstruction repaired the index");
    Ok(())
}

#[test]
fn default_self_describing_volume_roots_support_sync_repair_and_rebuild() -> TestResult {
    let f = fixture(64 * 1024 * 1024)?;
    for disk in &f.disks {
        cipherfs::sync::describe_directory_store(&disk.path)?;
    }
    let before = std::fs::read(f.disks[0].path.join("recover.py"))?;
    f.a.write_file(
        "with-format-files",
        b"ordinary CLI setup installs the frozen format helpers",
    )?;
    idle(&f.a, f.store.as_ref())?;
    assert!(cipherfs::sync::volumes::repair_volume_store(&f.a, f.config.id)?.complete);
    assert!(cipherfs::sync::volumes::rebuild_volume_map(&f.a, f.config.id)?.complete);
    assert_eq!(std::fs::read(f.disks[0].path.join("recover.py"))?, before);
    assert_eq!(f.a.fsck(true)?.staged_reference_count, 0);
    Ok(())
}

#[test]
fn removing_configuration_keeps_an_open_transport_until_its_owner_closes() -> TestResult {
    let f = fixture(8 * 1024 * 1024)?;
    let body = b"configuration removal keeps the explicit physical transport";
    f.a.write_file("retained-after-removal", body)?;
    idle(&f.a, f.store.as_ref())?;
    let before = f.store.list_index_tails()?;
    assert!(!before.is_empty());
    assert!(f.a.remove_store(&f.config.id)?);
    assert!(f.a.stores()?.is_empty());
    assert_eq!(f.store.list_index_tails()?, before);
    f.a.close()?;
    assert!(f.store.is_closed());
    assert!(f.store.list("i/", None, 1000).is_err());
    assert!(f.store.list_index_tails().is_err());
    let reopened = Vault::open(f.root.path().join("a"), "pw")?;
    assert!(reopened.stores()?.is_empty());
    assert_eq!(reopened.read_file("retained-after-removal")?, body);
    assert!(f.store.is_closed());
    assert!(f.store.list("i/", None, 1000).is_err());
    Ok(())
}

#[test]
fn raising_copies_with_unuploaded_writes_completes_and_places_them_with_the_new_count() -> TestResult
{
    let f = fixture(8 * 1024 * 1024)?;
    f.a.write_file("synced", &noise(32 * 1024))?;
    idle(&f.a, f.store.as_ref())?;
    // Written but not yet uploaded when the copy count changes, as on a live
    // owner: ordinary sync must place it with the new count, and it is not
    // a missing file.
    let unsynced: Vec<u8> = noise(48 * 1024).iter().map(|byte| byte ^ 0x5a).collect();
    f.a.write_file("unsynced", &unsynced)?;
    let report = cipherfs::sync::volumes::set_volume_copies(&f.a, f.config.id, 3)?;
    assert!(report.complete, "{report:?}");
    assert_eq!(report.pending_upload_files_count, 1);
    assert_eq!(report.missing_files_count, 0);
    let config =
        f.a.stores()?
            .into_iter()
            .find(|config| config.id == f.config.id)
            .ok_or("missing config")?;
    let store = open_store_for_vault(&f.a, &config.location)?;
    idle(&f.a, store.as_ref())?;
    let placements = |vault: &Vault| -> Result<Vec<usize>, Box<dyn std::error::Error>> {
        ["synced", "unsynced"]
            .into_iter()
            .map(|path| {
                Ok(vault
                    .volume_placement(f.config.id, vault.head(path)?.file)?
                    .ok_or("missing placement")?
                    .volume_ids
                    .len())
            })
            .collect()
    };
    assert_eq!(placements(&f.a)?, vec![3, 3]);
    // The derived map is reconstructed identically from the disks alone.
    f.a.clear_volume_placements(f.config.id)?;
    let rebuilt = cipherfs::sync::volumes::rebuild_volume_map(&f.a, f.config.id)?;
    assert!(rebuilt.complete, "{rebuilt:?}");
    assert_eq!(placements(&f.a)?, vec![3, 3]);
    Ok(())
}

#[test]
fn topology_change_waits_for_the_active_exchange() -> TestResult {
    use cipherfs::sync::{ObjectPage, ObjectStoreResult, PutResult};
    use std::sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    };
    use std::time::Duration;

    struct PausedDescriptor {
        inner: Arc<dyn ObjectStore>,
        paused: AtomicBool,
        entered: mpsc::Sender<()>,
        resume: Mutex<mpsc::Receiver<()>>,
    }
    impl ObjectStore for PausedDescriptor {
        fn volume_store_id(&self) -> Option<cipherfs::core::StoreId> {
            self.inner.volume_store_id()
        }
        fn online_volume_ids(&self) -> ObjectStoreResult<Option<Vec<cipherfs::core::StoreId>>> {
            self.inner.online_volume_ids()
        }
        fn volume_copies(&self) -> ObjectStoreResult<Option<u8>> {
            self.inner.volume_copies()
        }
        fn online_volume_paths(
            &self,
        ) -> ObjectStoreResult<Vec<(PathBuf, cipherfs::core::StoreId)>> {
            self.inner.online_volume_paths()
        }
        fn reconcile_volume_metadata(&self) -> ObjectStoreResult<()> {
            self.inner.reconcile_volume_metadata()
        }
        fn refresh_volume_topology(&self) -> ObjectStoreResult<()> {
            self.inner.refresh_volume_topology()
        }
        fn prepare_file_placement(
            &self,
            file: cipherfs::core::FileId,
            units: &[([u8; 32], u32)],
            cached: Option<&cipherfs::core::RemotePackPlacement>,
            locators: &cipherfs::core::vault::PackLocatorIndex,
        ) -> ObjectStoreResult<Option<cipherfs::core::RemotePackPlacement>> {
            self.inner
                .prepare_file_placement(file, units, cached, locators)
        }
        fn find_complete_version_placement(
            &self,
            units: &[([u8; 32], u32)],
            locators: &cipherfs::core::vault::PackLocatorIndex,
        ) -> ObjectStoreResult<Option<cipherfs::core::RemotePackPlacement>> {
            self.inner.find_complete_version_placement(units, locators)
        }
        fn confirm_pack_placement(
            &self,
            name: &ObjectName,
            placement: &cipherfs::core::RemotePackPlacement,
        ) -> ObjectStoreResult<bool> {
            self.inner.confirm_pack_placement(name, placement)
        }
        fn put_prepared_pack(
            &self,
            prepared: &cipherfs::core::PreparedRemotePack,
            placement: Option<&cipherfs::core::RemotePackPlacement>,
            payload: &mut dyn std::io::Read,
        ) -> ObjectStoreResult<PutResult> {
            self.inner.put_prepared_pack(prepared, placement, payload)
        }
        fn limits(&self) -> ObjectStoreLimits {
            self.inner.limits()
        }
        fn put(
            &self,
            name: &ObjectName,
            payload: &mut dyn std::io::Read,
        ) -> ObjectStoreResult<PutResult> {
            self.inner.put(name, payload)
        }
        fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
            self.inner.get(name)
        }
        fn get_to_writer(
            &self,
            name: &ObjectName,
            output: &mut (dyn std::io::Write + Send),
        ) -> ObjectStoreResult<bool> {
            self.inner.get_to_writer(name, output)
        }
        fn list(
            &self,
            prefix: &str,
            after: Option<&str>,
            size: usize,
        ) -> ObjectStoreResult<ObjectPage> {
            self.inner.list(prefix, after, size)
        }
        fn delete(&self, name: &ObjectName) -> ObjectStoreResult<()> {
            self.inner.delete(name)
        }
        fn read_descriptor(&self) -> ObjectStoreResult<Option<Vec<u8>>> {
            if !self.paused.swap(true, Ordering::AcqRel) {
                self.entered.send(()).expect("exchange entered");
                self.resume
                    .lock()
                    .expect("resume lock")
                    .recv()
                    .expect("resume exchange");
            }
            self.inner.read_descriptor()
        }
        fn create_descriptor(&self, bytes: &[u8]) -> ObjectStoreResult<PutResult> {
            self.inner.create_descriptor(bytes)
        }
        fn is_closed(&self) -> bool {
            self.inner.is_closed()
        }
    }
    let f = fixture(8 * 1024 * 1024)?;
    f.a.write_file("before-topology-race", b"public original body")?;
    idle(&f.a, f.store.as_ref())?;
    let frozen = Arc::new(cipherfs::sync::volumes::VolumeGroupStore::open(
        &f.config.location,
    )?);
    let (entered_tx, entered_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    let paused = PausedDescriptor {
        inner: frozen,
        paused: AtomicBool::new(false),
        entered: entered_tx,
        resume: Mutex::new(resume_rx),
    };
    let new_root = f.root.path().join("added-during-exchange");
    std::fs::create_dir(&new_root)?;
    let volume = VolumeConfig::new(new_root.clone());
    let (attempt_tx, attempt_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    std::thread::scope(|scope| -> TestResult {
        let exchange = scope.spawn(|| VaultSyncEngine::new(&f.a, &paused).synchronize());
        if let Err(error) = entered_rx.recv_timeout(Duration::from_secs(5)) {
            let _ = resume_tx.send(());
            let _ = exchange.join();
            return Err(error.into());
        }
        let vault = &f.a;
        let id = f.config.id;
        let mutation = scope.spawn(move || {
            let _ = attempt_tx.send(());
            let result = cipherfs::sync::volumes::add_volume(vault, id, volume);
            let _ = done_tx.send(());
            result
        });
        let attempt = attempt_rx.recv_timeout(Duration::from_secs(5));
        let early = done_rx.recv_timeout(Duration::from_secs(1));
        // Topology coordination must not hold the local Core writer while it
        // waits for the store exchange. Original writes remain available.
        let local_write =
            f.a.write_file("written-while-maintenance-waits", b"public concurrent body");
        let _ = resume_tx.send(());
        let synchronized = exchange.join().expect("exchange worker panicked");
        let report = mutation.join().expect("maintenance worker panicked")?;
        attempt?;
        local_write?;
        assert!(
            matches!(early, Err(mpsc::RecvTimeoutError::Timeout)),
            "topology was published during the active exchange: {synchronized:?}"
        );
        synchronized?;
        assert!(report.complete, "{report:?}");
        Ok(())
    })?;
    idle(&f.a, f.store.as_ref())?;
    assert_eq!(
        snapshot(&new_root, true)?,
        snapshot(&f.disks[0].path, true)?
    );
    Ok(())
}
