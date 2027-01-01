//! Real two-device large-content acceptance through FUSE, a directory store and Python recovery.

// An example reports what it did on the terminal.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#[path = "volume_store.rs"]
mod measured;
use cipherfs::core::{
    LogicalArtifactLimits, Role, Vault, index::PACKED_UNIT_OVERHEAD_BYTES, vault::PendingDevice,
};
use cipherfs::fuse::{EncryptedFuse, FuseMount, MountBackend};
use cipherfs::sync::{
    ObjectName, ObjectStore, SyncReport, VaultSyncEngine, register_store_content_source,
};
use measured::MeasuredStore;
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
};
type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const FILE_BYTES: u64 = 1_073_741_824;
const OBJECT_BYTES: u64 = 4_194_304;
const OBJECTS_COUNT: usize = 10_000;
const RANGE_BYTES: u64 = 1_048_576;
const PASSWORD: &str = "public-adaptive-large-acceptance-password";
const OBJECT_KEY: &[u8] = b"adaptive\0/object";
struct Source {
    output: blake3::OutputReader,
    remaining_bytes: u64,
}
impl Source {
    fn new(kind: &str, length_bytes: u64) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"cipherfs adaptive large acceptance v1");
        hasher.update(kind.as_bytes());
        Self {
            output: hasher.finalize_xof(),
            remaining_bytes: length_bytes,
        }
    }
    fn at(kind: &str, offset_bytes: u64, length_bytes: u64) -> Self {
        let mut source = Self::new(kind, length_bytes);
        source.output.set_position(offset_bytes);
        source
    }
}
impl Read for Source {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let length_bytes = (out.len() as u64).min(self.remaining_bytes) as usize;
        self.output.fill(&mut out[..length_bytes]);
        self.remaining_bytes -= length_bytes as u64;
        Ok(length_bytes)
    }
}
fn rss() -> Result<u64> {
    let status = fs::read_to_string("/proc/self/status")?;
    let bytes = status
        .lines()
        .find(|line| line.starts_with("VmHWM:"))
        .and_then(|line| line.split_whitespace().nth(1))
        .ok_or("VmHWM absent")?
        .parse::<u64>()?
        * 1024;
    assert!(bytes <= 536_870_912, "Client RSS {bytes}");
    Ok(bytes)
}
fn phase(name: &str) -> Result {
    eprintln!(
        "{}",
        serde_json::json!({"phase":name,"peak_rss_bytes":rss()?})
    );
    Ok(())
}
fn store(vault: &Vault) -> Result<Arc<MeasuredStore>> {
    let config = vault
        .stores()?
        .into_iter()
        .find(|config| {
            matches!(
                config.location,
                cipherfs::core::storage::StoreLocation::Volumes { .. }
            )
        })
        .ok_or("Volume config missing")?;
    Ok(Arc::new(MeasuredStore::new(
        cipherfs::sync::open_store_for_vault(vault, &config.location)?,
    )))
}
fn quiet(r: &SyncReport) -> bool {
    r.uploaded_segments == 0
        && r.applied_segments == 0
        && r.pending_segments == 0
        && r.waiting_for_content_segments == 0
        && r.uploaded_packs == 0
        && !r.position_published
        && !r.recovery_proof_deferred
        && r.gc.deleted_packs == 0
        && r.gc.deleted_segments == 0
        && r.gc.repacked_packs == 0
        && r.gc.repaired_locators == 0
}
fn settle(partial: &Vault, full: &Vault, store: &dyn ObjectStore) -> Result {
    let mut quiet_rounds_count = 0;
    for _ in 0..256 {
        // This fixture waits for a fully published snapshot on both devices.
        let p = VaultSyncEngine::new(partial, store)
            .with_publication_barrier(true)
            .synchronize()?;
        let f = VaultSyncEngine::new(full, store)
            .with_publication_barrier(true)
            .synchronize()?;
        let fetched = full.fetch_missing_content()?;
        if quiet(&p) && quiet(&f) && fetched.is_complete() {
            quiet_rounds_count += 1;
            if quiet_rounds_count == 2 {
                return Ok(());
            }
        } else {
            quiet_rounds_count = 0;
        }
    }
    Err("Large devices did not reach quiescence".into())
}
fn assert_replica_sets(vault: &Vault, copies: usize, exact: bool) -> Result {
    use cipherfs::sync::{DirectoryObjectStore, ObjectStoreLimits};
    use std::collections::{BTreeMap, BTreeSet};
    let config = vault
        .stores()?
        .into_iter()
        .find(|config| {
            matches!(
                config.location,
                cipherfs::core::storage::StoreLocation::Volumes { .. }
            )
        })
        .ok_or("Volume config absent")?;
    let cipherfs::core::storage::StoreLocation::Volumes { volumes, .. } = config.location else {
        return Err("Not volumes".into());
    };
    let mut physical = BTreeMap::new();
    let mut verified_bytes = 0u64;
    for volume in volumes.iter().filter(|volume| !volume.detached) {
        let descriptor = cipherfs::sync::volumes::read_volume_descriptor(&volume.path)?
            .ok_or("Volume descriptor absent")?;
        let directory = DirectoryObjectStore::open(&volume.path, ObjectStoreLimits::default())?;
        let mut names = BTreeSet::new();
        let mut after = None;
        loop {
            let page = directory.list("p/", after.as_deref(), 128)?;
            for entry in page.entries {
                let name = ObjectName::parse_checked(&entry.name)?;
                assert!(directory.get_to_writer(&name, &mut io::sink())?);
                verified_bytes += entry.size_bytes;
                names.insert(name);
            }
            match page.next_after {
                Some(next) => after = Some(next),
                None => break,
            }
        }
        physical.insert(descriptor.volume_id, names);
    }
    let locator = vault.pack_locator_index()?;
    let files = vault.volume_files()?;
    for (file, _) in &files {
        let units = vault.volume_file_units(*file)?;
        let mut complete: BTreeSet<_> = physical.keys().copied().collect();
        for (hash, _) in units {
            let locations = locator.locate(&hash)?;
            complete.retain(|id| {
                locations
                    .iter()
                    .any(|location| physical[id].contains(&location.pack))
            });
        }
        assert!(complete.len() >= copies);
        if exact {
            assert_eq!(complete.len(), copies);
        }
        let route = vault
            .volume_placement(config.id, *file)?
            .ok_or("File map absent")?;
        assert_eq!(route.volume_ids.len(), copies);
        assert!(route.volume_ids.iter().all(|id| complete.contains(id)));
    }
    println!(
        "{}",
        serde_json::json!({"scenario":"whole_file_replicas","files_count":files.len(),"copies":copies,"exact":exact,"verified_ciphertext_bytes":verified_bytes,"peak_rss_bytes":rss()?})
    );
    Ok(())
}
fn small_key(index: usize) -> Vec<u8> {
    let mut key = b"volume\0/small/".to_vec();
    key.extend_from_slice(&(index as u64).to_be_bytes());
    key
}
fn related_file_units(
    vault: &Vault,
    offset: u64,
    length: u64,
) -> Result<Vec<(ObjectName, u64, u64)>> {
    let locator = vault.pack_locator_index()?;
    let mut position = 0u64;
    let mut related = Vec::new();
    for hash in vault.content_units("large.bin")? {
        let locations = locator.locate(&hash)?;
        // The fixture is incompressible, so every copy uses scheme 1 and
        // stores its plaintext plus nonce and tag; the final position check
        // fails if any copy were shorter.
        let size = locations
            .first()
            .ok_or("File unit locator missing")?
            .length_bytes
            .checked_sub(u64::from(PACKED_UNIT_OVERHEAD_BYTES))
            .ok_or("Unit shorter than packed-unit overhead")?;
        if position < offset + length && position + size > offset {
            related.extend(
                locations
                    .into_iter()
                    .map(|location| (location.pack, location.offset_bytes, location.length_bytes)),
            );
        }
        position += size;
    }
    assert_eq!(
        position, FILE_BYTES,
        "Incompressible fixture must have uncompressed ciphertext units"
    );
    Ok(related)
}
fn related_object_units(vault: &Vault) -> Result<Vec<(ObjectName, u64, u64)>> {
    // This 4 MiB raw-key fixture uses the frozen single-unit object profile.
    let file = vault.head_object(OBJECT_KEY)?.file;
    let units = vault.volume_file_units(file)?;
    assert_eq!(units.len(), 1);
    let (hash, plain_bytes) = units[0];
    assert_eq!(u64::from(plain_bytes), OBJECT_BYTES);
    let locations = vault.pack_locator_index()?.locate(&hash)?;
    assert!(!locations.is_empty());
    Ok(locations
        .into_iter()
        .map(|location| (location.pack, location.offset_bytes, location.length_bytes))
        .collect())
}
fn check_related_ranges(
    actual: &[(ObjectName, u64, u64)],
    allowed: &[(ObjectName, u64, u64)],
) -> Result {
    assert!(!actual.is_empty());
    assert!(actual.len() < 64);
    for (pack, offset, length) in actual {
        let mut cursor = *offset;
        let end = offset + length;
        while cursor < end {
            let (_, _, size) = allowed
                .iter()
                .find(|(name, start, size)| {
                    name == pack && *start == cursor && cursor + size <= end
                })
                .ok_or("Cold read included an unrelated unit or pack byte")?;
            cursor += size;
        }
        assert_eq!(cursor, end);
    }
    Ok(())
}
/// The longest stored copy of any published unit, from the ranges its
/// locators state: a copy's length depends on its scheme, not only on the
/// plaintext length a version records.
fn max_ciphertext_unit_bytes(vault: &Vault) -> Result<u64> {
    let locator = vault.pack_locator_index()?;
    let mut maximum = 0;
    for (name, _) in vault.export_segments_since(&[])? {
        if let ObjectName::Segment { device, seq, .. } = name {
            for (hash, _) in vault.segment_units(&device, seq)? {
                for location in locator.locate(&hash)? {
                    maximum = maximum.max(location.length_bytes);
                }
            }
        }
    }
    if maximum == 0 {
        return Err("No content units published".into());
    }
    Ok(maximum)
}
fn clear(partial: &Vault) -> Result {
    partial.collect_closed_file_handles()?;
    let mut policy = partial.local_content_policy()?;
    policy.read_cache_max_bytes = 0;
    partial.set_local_content_policy(&policy)?;
    partial.evict_read_cache()?;
    assert_eq!(partial.cached_content_bytes()?, 0);
    Ok(())
}
fn cold(vault_path: &Path, kind: &str, max_ciphertext_unit_bytes: u64) -> Result {
    let vault = Vault::open(vault_path, PASSWORD)?;
    let store = store(&vault)?;
    register_store_content_source(&vault, store.clone())?;
    assert_eq!(vault.cached_content_bytes()?, 0);
    store.reset_counters();
    let total_bytes = if kind == "file" {
        FILE_BYTES
    } else {
        OBJECT_BYTES
    };
    let offset_bytes = total_bytes / 2;
    let related = if kind == "file" {
        related_file_units(&vault, offset_bytes, RANGE_BYTES)?
    } else {
        related_object_units(&vault)?
    };
    let actual = if kind == "file" {
        vault.read_range("large.bin", offset_bytes, RANGE_BYTES)?
    } else {
        vault.get_object_range(OBJECT_KEY, offset_bytes, RANGE_BYTES)?
    };
    let mut expected = vec![0; RANGE_BYTES as usize];
    Source::at(kind, offset_bytes, RANGE_BYTES).read_exact(&mut expected)?;
    if actual != expected {
        return Err("Cold range differs from deterministic source".into());
    }
    let work = store.counters();
    assert!(
        work.get_returned_bytes >= RANGE_BYTES
            && work.get_returned_bytes <= 3 * max_ciphertext_unit_bytes,
        "Cold read fetched {} bytes",
        work.get_returned_bytes
    );
    assert_eq!(work.delete_count, 0);
    assert_eq!(
        work.get_count, work.range_get_count,
        "cold read fetched an entire object"
    );
    check_related_ranges(&store.ranges()?, &related)?;
    println!(
        "{}",
        serde_json::json!({"scenario":"cold_range","namespace":kind,"offset_bytes":offset_bytes,"range_bytes":RANGE_BYTES,"get_returned_bytes":work.get_returned_bytes,"store_work":work.as_json(),"max_ciphertext_unit_bytes":max_ciphertext_unit_bytes,"delete_count":work.delete_count,"peak_rss_bytes":rss()?})
    );
    clear(&vault)?;
    vault.close()?;
    Ok(())
}
fn copy_tree(source: &Path, destination: &Path) -> Result {
    fs::create_dir(destination)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let target = destination.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_dir() {
            copy_tree(&entry.path(), &target)?
        } else if kind.is_file() {
            fs::copy(entry.path(), target)?;
        } else {
            return Err("Unexpected non-regular encrypted store entry".into());
        }
    }
    Ok(())
}
fn files(root: &Path) -> Result<Vec<PathBuf>> {
    let mut output = Vec::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            output.extend(files(&entry.path())?)
        } else if entry.file_type()?.is_file() {
            output.push(entry.path())
        } else {
            return Err("Unexpected export entry".into());
        }
    }
    output.sort();
    Ok(output)
}
struct Verify {
    source: Source,
    recovered: fs::File,
    verified_bytes: u64,
}
impl Write for Verify {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        let mut expected = vec![0; input.len()];
        self.source.read_exact(&mut expected)?;
        if input != expected {
            return Err(io::Error::other(format!(
                "Device bytes differ at {}",
                self.verified_bytes
            )));
        }
        self.recovered.read_exact(&mut expected)?;
        if input != expected {
            return Err(io::Error::other(format!(
                "Independent export differs at {}",
                self.verified_bytes
            )));
        }
        self.verified_bytes += input.len() as u64;
        Ok(input.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn verify(vault: &Vault, plain: &Path, object: &Path, label: &str) -> Result {
    for (kind, length_bytes, path) in [
        ("file", FILE_BYTES, plain.join("large.bin")),
        ("object", OBJECT_BYTES, object.to_owned()),
    ] {
        let mut output = Verify {
            source: Source::new(kind, length_bytes),
            recovered: fs::File::open(path)?,
            verified_bytes: 0,
        };
        let observed = if kind == "file" {
            vault.read_to_writer("large.bin", &mut output)?
        } else {
            vault.get_object_to_writer(OBJECT_KEY, &mut output)?
        };
        assert_eq!(observed, length_bytes);
        assert_eq!(output.verified_bytes, length_bytes);
        let mut eof = [0];
        assert_eq!(output.recovered.read(&mut eof)?, 0);
        println!(
            "{}",
            serde_json::json!({"scenario":"bytewise","device":label,"namespace":kind,"verified_bytes":output.verified_bytes,"peak_rss_bytes":rss()?})
        );
    }
    for index in 0..OBJECTS_COUNT - 1 {
        let key = small_key(index);
        let head = vault.head_object(&key)?;
        let mut output = Verify {
            source: Source::new(&format!("small-{index}"), 256),
            recovered: fs::File::open(plain.join("objects").join(head.file.to_string()))?,
            verified_bytes: 0,
        };
        assert_eq!(vault.get_object_to_writer(&key, &mut output)?, 256);
        assert_eq!(output.verified_bytes, 256);
    }
    println!(
        "{}",
        serde_json::json!({"scenario":"small_objects_bytewise","device":label,"objects_count":OBJECTS_COUNT-1,"peak_rss_bytes":rss()?})
    );
    let report = vault.fsck(true)?;
    assert_eq!(report.staged_reference_count, 0);
    assert_eq!(report.pending_record_count, 0);
    assert_eq!(report.missing_unit_count, 0);
    println!(
        "{}",
        serde_json::json!({"scenario":"fsck","device":label,"missing_unit_count":report.missing_unit_count,"staged_reference_count":report.staged_reference_count,"pending_record_count":report.pending_record_count,"peak_rss_bytes":rss()?})
    );
    Ok(())
}
fn list_and_check(store: &dyn ObjectStore) -> Result<u64> {
    let mut after = None;
    let mut count = 0;
    loop {
        let page = store.list("", after.as_deref(), 1000)?;
        for item in page.entries {
            let prefix = item.name.split('/').next().ok_or("Object prefix absent")?;
            assert!(
                ["v", "s", "i", "p", "r"].contains(&prefix),
                "Unexpected store object {}",
                item.name
            );
            assert!(ObjectName::parse(&item.name).is_some());
            count += 1;
        }
        match page.next_after {
            None => break,
            Some(next) => {
                assert!(after.as_ref().is_none_or(|old| old < &next));
                after = Some(next)
            }
        }
    }
    Ok(count)
}
fn acceptance(root: &Path) -> Result {
    let partial_path = root.join("partial");
    let full_path = root.join("full");
    let store_path = root.join("store");
    fs::create_dir(&store_path)?;
    let (partial, recovery) = Vault::create_with_recovery_key(&partial_path, PASSWORD)?;
    partial.set_role(Role::Partial)?;
    let pending = PendingDevice::new("adaptive full")?.with_role(Role::Full);
    let bundle = partial.enroll_device(&pending.request()?)?;
    let full = pending.complete(
        &full_path,
        PASSWORD,
        &bundle,
        LogicalArtifactLimits::default(),
    )?;
    let mut volumes = Vec::new();
    for index in 0..6 {
        let path = store_path.join(format!("disk-{index}"));
        fs::create_dir(&path)?;
        let volume = cipherfs::core::storage::VolumeConfig::new(path);
        cipherfs::sync::volumes::set_volume_capacity_for_testing(
            &volume.path,
            Some(2 * 1024 * 1024 * 1024),
        )?;
        volumes.push(volume);
    }
    let config = cipherfs::sync::volumes::add_volume_store(
        &partial,
        volumes,
        2,
        cipherfs::core::ObjectNameEncoding::CURRENT,
    )?;
    full.add_store(config.clone())?;
    let mut measured = store(&partial)?;
    register_store_content_source(&partial, measured.clone())?;
    register_store_content_source(&full, measured.clone())?;
    settle(&partial, &full, measured.as_ref())?;
    let mountpoint = root.join("mount");
    fs::create_dir(&mountpoint)?;
    let session = FuseMount::new(EncryptedFuse::with_vault(partial.clone()))
        .backend(MountBackend::Kernel)
        .mount_point(&mountpoint)?
        .mount()?
        .spawn()?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(mountpoint.join("large.bin"))?;
    let mut source = Source::new("file", FILE_BYTES);
    let mut buffer = vec![0; 131_072];
    let mut written_bytes = 0;
    while written_bytes < FILE_BYTES {
        source.read_exact(&mut buffer)?;
        file.write_all(&buffer)?;
        written_bytes += buffer.len() as u64;
    }
    file.sync_all()?;
    drop(file);
    drop(session);
    assert_eq!(partial.file_history("large.bin")?.len(), 1);
    phase("partial_fuse_one_gib_written")?;
    println!(
        "{}",
        serde_json::json!({"scenario":"fuse_write","written_bytes":written_bytes,"write_slice_bytes":buffer.len(),"versions_count":partial.file_history("large.bin")?.len(),"peak_rss_bytes":rss()?})
    );
    partial.put_object_from_reader_with_size_hint(
        OBJECT_KEY,
        Source::new("object", OBJECT_BYTES),
        Some(OBJECT_BYTES),
    )?;
    for index in 0..OBJECTS_COUNT - 1 {
        partial.put_object_from_reader_with_size_hint(
            &small_key(index),
            Source::new(&format!("small-{index}"), 256),
            Some(256),
        )?;
    }
    partial.flush_pending_records()?;
    assert_eq!(partial.list_objects()?.len(), OBJECTS_COUNT);
    phase("partial_ten_thousand_objects_written")?;
    let max_ciphertext_unit_bytes = max_ciphertext_unit_bytes(&partial)?;
    let object_file = partial.head_object(OBJECT_KEY)?.file;
    settle(&partial, &full, measured.as_ref())?;
    phase("full_volume_sync_quiet")?;
    assert_replica_sets(&partial, 2, true)?;
    assert_eq!(measured.counters().delete_count, 0);
    assert!(cipherfs::sync::volumes::set_volume_copies(&full, config.id, 3)?.complete);
    let file = full.head("large.bin")?.file;
    let drained = full
        .volume_placement(config.id, file)?
        .ok_or("Large placement missing")?
        .volume_ids[0];
    assert!(cipherfs::sync::volumes::drain_volume(&full, config.id, drained)?.complete);
    let refreshed = full
        .stores()?
        .into_iter()
        .find(|saved| saved.id == config.id)
        .ok_or("Updated config missing")?;
    partial.add_store(refreshed.clone())?;
    let route = full
        .volume_placement(config.id, file)?
        .ok_or("Replacement placement missing")?;
    let target = route.volume_ids[0];
    let unit = full.content_units("large.bin")?[0];
    let locations = full.pack_locator_index()?.locate(&unit)?;
    let cipherfs::core::storage::StoreLocation::Volumes {
        volumes: ref roots, ..
    } = refreshed.location
    else {
        return Err("Not volumes".into());
    };
    let lost_volume = roots
        .iter()
        .find(|volume| {
            cipherfs::sync::volumes::read_volume_descriptor(&volume.path)
                .ok()
                .flatten()
                .is_some_and(|descriptor| descriptor.volume_id == target)
        })
        .ok_or("Target root missing")?;
    let lost = locations
        .iter()
        .map(|location| lost_volume.path.join(location.pack.to_string()))
        .find(|path| path.is_file())
        .ok_or("Target pack missing")?;
    fs::remove_file(lost)?; // Isolated physical-loss injection, never ObjectStore DELETE.
    let repaired = cipherfs::sync::volumes::repair_volume_store(&full, config.id)?;
    assert!(repaired.complete);
    assert!(repaired.copied_packs_count > 0);
    println!(
        "{}",
        serde_json::json!({"scenario":"volume_maintenance","physical_fault_removed_packs_count":1,"copied_packs_count":repaired.copied_packs_count,"delete_count":measured.counters().delete_count,"peak_rss_bytes":rss()?})
    );
    assert_eq!(measured.counters().delete_count, 0);
    measured = store(&partial)?;
    register_store_content_source(&partial, measured.clone())?;
    register_store_content_source(&full, measured.clone())?;
    settle(&partial, &full, measured.as_ref())?;
    phase("volume_maintenance_full_sync_quiet")?;
    assert_replica_sets(&partial, 3, false)?;
    assert!(full.is_content_cached("large.bin")?);
    let full_report = full
        .fsck(true)
        .map_err(|error| format!("Full volume data fsck after maintenance failed: {error}"))?;
    assert_eq!(full_report.missing_unit_count, 0);
    assert_eq!(full_report.staged_reference_count, 0);
    assert_eq!(full_report.pending_record_count, 0);
    let init_info = partial.init_info()?;
    let independent = root.join("independent");
    fs::create_dir(&independent).map_err(|error| {
        format!("Creating independent volume recovery directory failed: {error}")
    })?;
    let init_info_path = independent.join("init-info.json");
    fs::write(
        &init_info_path,
        serde_json::to_vec_pretty(
            &serde_json::json!({"format":"cipherfs-init-info","version":1,"trust_anchor":init_info.trust_anchor,"stores":init_info.stores}),
        )?,
    )?;
    clear(&partial)
        .map_err(|error| format!("Clearing Partial before cold volume reads failed: {error}"))?;
    partial
        .close()
        .map_err(|error| format!("Closing Partial before cold volume reads failed: {error}"))?;
    for kind in ["file", "object"] {
        // Cargo may relink this shared output during a long acceptance run.
        // Re-exec the running inode even if its original pathname was replaced.
        let output = Command::new("/proc/self/exe")
            .arg("cold")
            .arg(&partial_path)
            .arg(kind)
            .arg(max_ciphertext_unit_bytes.to_string())
            .output()
            .map_err(|error| format!("Spawning cold volume reader failed: {error}"))?;
        print!("{}", String::from_utf8_lossy(&output.stdout));
        eprint!("{}", String::from_utf8_lossy(&output.stderr));
        assert!(output.status.success(), "Fresh cold child failed");
    }
    let mut independent_roots = Vec::new();
    for (index, volume) in roots.iter().filter(|volume| !volume.detached).enumerate() {
        let destination = independent.join(format!("volume-{index}"));
        copy_tree(&volume.path, &destination)?;
        independent_roots.push(destination);
    }
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"));
    let python_site =
        PathBuf::from(std::env::var_os("CARGO_TARGET_DIR").unwrap_or_else(|| "/target".into()))
            .join("cipherfs-recover-python-2");
    assert!(
        python_site.join(".complete").is_file(),
        "Run original pinned recovery bootstrap first"
    );
    let plain = independent.join("plaintext");
    let wrapper = r#"import json, resource, runpy, sys
sys.argv = sys.argv[1:]
try:
    runpy.run_path(sys.argv[0], run_name='__main__')
finally:
    peak_rss_bytes = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
    print(json.dumps({'scenario':'independent_reader_rss','peak_rss_bytes':peak_rss_bytes}))
    if peak_rss_bytes > 536870912:
        raise SystemExit('Independent reader exceeds client RSS limit')
"#;
    let mut command = Command::new("python3");
    command
        .arg("-c")
        .arg(wrapper)
        .arg(workspace.join("tools/recover_stream.py"))
        .arg("export-store")
        .arg(&independent_roots[0])
        .arg(&plain)
        .arg("--trust-anchor")
        .arg(&init_info_path)
        .env(
            "CIPHERFS_RECOVERY_KEY_SECRET",
            recovery.to_text().expose_secret(),
        )
        .env(
            "PYTHONPATH",
            format!(
                "{}:{}",
                workspace.join("tools").display(),
                python_site.display()
            ),
        )
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .current_dir(&independent);
    for root in &independent_roots[1..] {
        command.arg("--volume").arg(root);
    }
    let status = command.status()?;
    assert!(status.success(), "Independent store-only reader failed");
    let exported = files(&plain)?;
    assert_eq!(exported.len(), OBJECTS_COUNT + 2);
    let mapping_path = plain.join("objects/keys.jsonl");
    let mapping = fs::read_to_string(&mapping_path)?
        .lines()
        .map(serde_json::from_str::<serde_json::Value>)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    assert_eq!(mapping.len(), OBJECTS_COUNT);
    let object_name = object_file.to_string();
    let large = mapping
        .iter()
        .find(|entry| entry["file_id"] == object_name)
        .ok_or("Large object mapping absent")?;
    assert_eq!(large["key_base64"], "YWRhcHRpdmUAL29iamVjdA==");
    let object = plain.join("objects").join(object_name);
    assert_eq!(fs::metadata(&object)?.len(), OBJECT_BYTES);
    assert_eq!(fs::metadata(plain.join("large.bin"))?.len(), FILE_BYTES);
    let partial = Vault::open(&partial_path, PASSWORD)?;
    measured = store(&partial)?;
    register_store_content_source(&partial, measured.clone())?;
    verify(&partial, &plain, &object, "partial")?;
    verify(&full, &plain, &object, "full")?;
    let objects_count = list_and_check(measured.as_ref())?;
    assert_eq!(measured.counters().delete_count, 0);
    println!(
        "{}",
        serde_json::json!({"scenario":"volume_large_complete","file_bytes":FILE_BYTES,"largest_object_bytes":OBJECT_BYTES,"api_objects_count":OBJECTS_COUNT,"store_objects_count":objects_count,"store_work":measured.counters().as_json(),"delete_count":measured.counters().delete_count,"peak_rss_bytes":rss()?})
    );
    partial.close()?;
    full.close()?;
    Ok(())
}
pub(super) fn run() -> Result {
    let args: Vec<_> = std::env::args_os().collect();
    if args.get(1).is_some_and(|value| value == "cold") {
        return cold(
            Path::new(args.get(2).ok_or("Partial path absent")?),
            args.get(3)
                .and_then(|value| value.to_str())
                .ok_or("Namespace absent")?,
            args.get(4)
                .and_then(|value| value.to_str())
                .ok_or("Unit maximum absent")?
                .parse()?,
        );
    }
    let directory = std::env::var_os("CIPHERFS_ADAPTIVE_DATA_DIRECTORY_PATH");
    let root = if let Some(path) = directory {
        tempfile::Builder::new()
            .prefix("cipherfs-adaptive-large-")
            .tempdir_in(path)?
    } else {
        tempfile::Builder::new()
            .prefix("cipherfs-adaptive-large-")
            .tempdir()?
    };
    acceptance(root.path())
}
