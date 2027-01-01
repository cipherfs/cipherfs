//! Real two-device large-content acceptance through FUSE, a directory store and Python recovery.

// An example reports what it did on the terminal.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#[path = "adaptive_store.rs"]
mod measured;
use cipherfs::core::{LogicalArtifactLimits, Role, Vault, vault::PendingDevice};
use cipherfs::fuse::{EncryptedFuse, FuseMount, MountBackend};
use cipherfs::sync::{
    DirectoryObjectStore, ObjectName, ObjectStore, ObjectStoreLimits, SyncReport, VaultSyncEngine,
    register_store_content_source,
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
const FILE_BYTES: u64 = 4_294_967_296;
const OBJECT_BYTES: u64 = 1_073_741_824;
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
fn store(path: &Path) -> Result<Arc<MeasuredStore>> {
    Ok(Arc::new(MeasuredStore::new(Arc::new(
        DirectoryObjectStore::open(path, ObjectStoreLimits::default())?,
    ))))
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
fn cold(
    vault_path: &Path,
    store_path: &Path,
    kind: &str,
    max_ciphertext_unit_bytes: u64,
) -> Result {
    let vault = Vault::open(vault_path, PASSWORD)?;
    let store = store(store_path)?;
    register_store_content_source(&vault, store.clone())?;
    assert_eq!(vault.cached_content_bytes()?, 0);
    store.reset_counters();
    let total_bytes = if kind == "file" {
        FILE_BYTES
    } else {
        OBJECT_BYTES
    };
    let offset_bytes = total_bytes / 2;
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
    let measured = store(&store_path)?;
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
    phase("partial_fuse_four_gib_written")?;
    println!(
        "{}",
        serde_json::json!({"scenario":"fuse_write","written_bytes":written_bytes,"write_slice_bytes":buffer.len(),"versions_count":partial.file_history("large.bin")?.len(),"peak_rss_bytes":rss()?})
    );
    partial.put_object_from_reader_with_size_hint(
        OBJECT_KEY,
        Source::new("object", OBJECT_BYTES),
        Some(OBJECT_BYTES),
    )?;
    partial.flush_pending_records()?;
    phase("partial_object_one_gib_written")?;
    let max_ciphertext_unit_bytes = max_ciphertext_unit_bytes(&partial)?;
    let object_file = partial.head_object(OBJECT_KEY)?.file;
    settle(&partial, &full, measured.as_ref())?;
    phase("full_directory_sync_quiet")?;
    assert!(full.is_content_cached("large.bin")?);
    let full_report = full.fsck(true)?;
    assert_eq!(full_report.missing_unit_count, 0);
    assert_eq!(full_report.staged_reference_count, 0);
    assert_eq!(full_report.pending_record_count, 0);
    let init_info = partial.init_info()?;
    let independent = root.join("independent");
    fs::create_dir(&independent)?;
    let init_info_path = independent.join("init-info.json");
    fs::write(
        &init_info_path,
        serde_json::to_vec_pretty(
            &serde_json::json!({"format":"cipherfs-init-info","version":1,"trust_anchor":init_info.trust_anchor,"stores":init_info.stores}),
        )?,
    )?;
    clear(&partial)?;
    partial.close()?;
    for kind in ["file", "object"] {
        // Cargo may relink this shared output during a long acceptance run.
        // Re-exec the running inode even if its original pathname was replaced.
        let output = Command::new("/proc/self/exe")
            .arg("cold")
            .arg(&partial_path)
            .arg(&store_path)
            .arg(kind)
            .arg(max_ciphertext_unit_bytes.to_string())
            .output()?;
        print!("{}", String::from_utf8_lossy(&output.stdout));
        eprint!("{}", String::from_utf8_lossy(&output.stderr));
        assert!(output.status.success(), "Fresh cold child failed");
    }
    copy_tree(&store_path, &independent.join("store"))?;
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
    let status = Command::new("python3")
        .arg("-c")
        .arg(wrapper)
        .arg(workspace.join("tools/recover_stream.py"))
        .arg("export-store")
        .arg(independent.join("store"))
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
        .current_dir(&independent)
        .status()?;
    assert!(status.success(), "Independent store-only reader failed");
    let exported = files(&plain)?;
    assert_eq!(exported.len(), 3);
    let mapping_path = plain.join("objects/keys.jsonl");
    let mapping = fs::read_to_string(&mapping_path)?
        .lines()
        .map(serde_json::from_str::<serde_json::Value>)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    assert_eq!(mapping.len(), 1);
    assert_eq!(mapping[0]["file_id"], object_file.to_string());
    assert_eq!(mapping[0]["key_base64"], "YWRhcHRpdmUAL29iamVjdA==");
    let object = exported
        .into_iter()
        .find(|path| *path != plain.join("large.bin") && *path != mapping_path)
        .ok_or("Recovered object absent")?;
    assert_eq!(fs::metadata(&object)?.len(), OBJECT_BYTES);
    assert_eq!(fs::metadata(plain.join("large.bin"))?.len(), FILE_BYTES);
    let partial = Vault::open(&partial_path, PASSWORD)?;
    register_store_content_source(&partial, measured.clone())?;
    verify(&partial, &plain, &object, "partial")?;
    verify(&full, &plain, &object, "full")?;
    let objects_count = list_and_check(measured.as_ref())?;
    assert_eq!(measured.counters().delete_count, 0);
    println!(
        "{}",
        serde_json::json!({"scenario":"adaptive_large_complete","file_bytes":FILE_BYTES,"object_bytes":OBJECT_BYTES,"objects_count":objects_count,"store_work":measured.counters().as_json(),"delete_count":measured.counters().delete_count,"peak_rss_bytes":rss()?})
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
            Path::new(args.get(3).ok_or("Store path absent")?),
            args.get(4)
                .and_then(|value| value.to_str())
                .ok_or("Namespace absent")?,
            args.get(5)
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
