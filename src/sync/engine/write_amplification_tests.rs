//! Isolated write-transaction budgets for delivery and idle exchanges.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
use super::*;
use cipherfs::core::work_metrics::WorkMeasurement;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn isolated(name: &str) -> Result<bool, Box<dyn std::error::Error>> {
    if std::env::var("CIPHERFS_SYNC_WORK_CHILD").as_deref() == Ok(name) {
        return Ok(false);
    }
    let output = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env("CIPHERFS_SYNC_WORK_CHILD", name)
        .output()?;
    println!("{}", String::from_utf8_lossy(&output.stdout));
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(true)
}
fn wchar() -> u64 {
    std::fs::read_to_string("/proc/self/io")
        .ok()
        .and_then(|text| {
            text.lines()
                .find_map(|line| line.strip_prefix("wchar: "))
                .and_then(|value| value.parse().ok())
        })
        .unwrap_or(0)
}

#[test]
fn unchanged_exchange_opens_no_write_transaction() -> TestResult {
    if isolated(
        "sync::engine::write_amplification_tests::unchanged_exchange_opens_no_write_transaction",
    )? {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("vault"), "pw")?;
    std::fs::create_dir(root.path().join("store"))?;
    let store =
        crate::sync::DirectoryObjectStore::open(root.path().join("store"), Default::default())?;
    vault.write_file("object", &vec![42; 40 * 1024])?;
    super::configure_any_test_store(&vault, &store, false)?;
    let engine = VaultSyncEngine::new(&vault, &store);
    for _ in 0..8 {
        engine.synchronize()?;
    }
    let measurement = WorkMeasurement::begin_thread()?;
    let before = wchar();
    let report = engine.synchronize()?;
    let wchar_bytes = wchar() - before;
    let work = measurement.finish();
    println!(
        "idle_exchange: wchar_bytes={wchar_bytes} work_counters={}",
        serde_json::to_string(&work)?
    );
    assert_eq!(report.uploaded_segments, 0);
    assert_eq!(report.uploaded_packs, 0);
    assert!(!report.position_published);
    assert_eq!(work.metadata_write_transaction_count, 0);
    assert_eq!(work.metadata_commit_count, 0);
    assert_eq!(work.audit_commit_count, 0);
    assert_eq!(work.pack_fsync_count, 0);
    Ok(())
}

#[test]
fn confirmed_pack_batch_has_one_publication_commit() -> TestResult {
    if isolated(
        "sync::engine::write_amplification_tests::confirmed_pack_batch_has_one_publication_commit",
    )? {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("vault"), "pw")?;
    // Measure the explicit signed-publication boundary, including all three slots.
    vault.set_role(cipherfs::core::index::Role::Partial)?;
    let mut options = vault.write_options()?;
    options.publisher.publish_window_ms = 0;
    vault.set_write_options(options)?;
    std::fs::create_dir(root.path().join("store"))?;
    let store =
        crate::sync::DirectoryObjectStore::open(root.path().join("store"), Default::default())?;
    let engine = VaultSyncEngine::new(&vault, &store);
    let id = engine.store_id()?;
    let mut prepared = Vec::new();
    for index in 0..3 {
        let name = format!("object-{index}");
        vault.write_file(&name, &vec![42 + index; 40 * 1024])?;
        let hash = vault.content_units(&name)?[0];
        let bytes = vault
            .get_cached_ciphertext(&hash)?
            .ok_or("missing ciphertext")?;
        assert!(vault.append_remote_pack_unit(hash, &bytes)?.is_empty());
        prepared.push(vault.flush_repair_pack()?.ok_or("missing preparation")?);
    }
    let mut cache = super::ContentRoundCache::default();
    let mut round = engine.content_round(id, &mut cache)?;
    for preparation in &prepared {
        let bytes = vault.prepared_remote_pack_bytes(preparation)?;
        assert_eq!(
            store.put(&preparation.locator.pack, &mut bytes.as_slice())?,
            PutResult::Created
        );
        round.completed_uploads.push(preparation.clone());
    }
    let measurement = WorkMeasurement::begin_thread()?;
    let before = wchar();
    engine.commit_pack_uploads(&mut round)?;
    let wchar_bytes = wchar() - before;
    let work = measurement.finish();
    println!(
        "pack_publications: packs_count=3 wchar_bytes={wchar_bytes} work_counters={}",
        serde_json::to_string(&work)?
    );
    assert_eq!(work.metadata_commit_count, 1);
    assert_eq!(work.audit_commit_count, 0);
    assert_eq!(work.pack_fsync_count, 0);
    assert!(round.completed_uploads.is_empty());
    assert!(vault.pending_remote_packs(8)?.is_empty());
    for preparation in &prepared {
        assert!(vault.store_has_pack(&id, &preparation.locator.pack)?);
        assert!(
            vault
                .pack_slot_publication(preparation.prepared.pack_id)?
                .is_some()
        );
        assert!(vault.prepared_remote_pack_bytes(preparation).is_err());
    }
    vault.fsck(true)?;
    Ok(())
}

#[test]
fn equal_or_lower_store_cursors_do_not_open_a_writer() -> TestResult {
    if isolated(
        "sync::engine::write_amplification_tests::equal_or_lower_store_cursors_do_not_open_a_writer",
    )? {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "pw")?;
    let id = StoreId([7; 16]);
    let marks = vault
        .local_frontier()?
        .into_iter()
        .map(|entry| (entry.device, entry.seq))
        .collect();
    vault.set_store_marks_for(&id, &marks, true)?;
    let lower = BTreeMap::from([(vault.device_id()?, 0)]);
    let measurement = WorkMeasurement::begin_thread()?;
    vault.set_store_marks(&id, &marks)?;
    vault.set_store_marks(&id, &lower)?;
    vault.set_store_content_marks(&id, &marks)?;
    vault.set_store_marks_for(&id, &marks, true)?;
    let work = measurement.finish();
    println!("unchanged_cursors: {work:?}");
    assert_eq!(work.metadata_write_transaction_count, 0);
    assert_eq!(work.metadata_commit_count, 0);
    assert_eq!(vault.store_marks(&id)?, marks);
    assert_eq!(vault.store_content_marks(&id)?, marks);
    Ok(())
}

#[test]
fn planned_volume_placements_commit_once_per_exchange() -> TestResult {
    if isolated(
        "sync::engine::write_amplification_tests::planned_volume_placements_commit_once_per_exchange",
    )? {
        return Ok(());
    }
    #[derive(Clone, Default)]
    struct Capture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let captured = Capture::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || writer.clone())
        .finish();
    let _subscriber = tracing::subscriber::set_default(subscriber);
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("vault"), "pw")?;
    vault.set_role(cipherfs::core::index::Role::Partial)?;
    let mut volumes = Vec::new();
    for name in ["first-disk", "second-disk"] {
        let disk = root.path().join(name);
        std::fs::create_dir(&disk)?;
        crate::sync::volumes::set_volume_capacity_for_testing(&disk, Some(1024 * 1024 * 1024))
            .unwrap();
        volumes.push(cipherfs::core::storage::VolumeConfig::new(disk));
    }
    let config = crate::sync::volumes::add_volume_store(
        &vault,
        volumes,
        1,
        cipherfs::core::ObjectNameEncoding::CURRENT,
    )?;
    let store = crate::sync::open_store_for_vault(&vault, &config.location)?;
    vault.write_file("first", &vec![42; 40 * 1024])?;
    vault.write_file("second", &vec![43; 40 * 1024])?;
    captured.0.lock().unwrap().clear();
    VaultSyncEngine::new(&vault, store.as_ref()).synchronize()?;
    let log = String::from_utf8(captured.0.lock().unwrap().clone())?;
    let commits = log
        .lines()
        .filter(|line| {
            line.contains("Committed metadata table touches")
                && line.contains("\"volume_placement\"")
        })
        .count();
    assert_eq!(commits, 1, "{log}");
    let files = [vault.head("first")?.file, vault.head("second")?.file];
    for file in files {
        assert!(vault.volume_placement(config.id, file)?.is_some());
    }
    let disk = root.path().join("first-disk");
    let member = crate::sync::volumes::read_volume_descriptor(&disk)?.unwrap();
    let drained = crate::sync::volumes::drain_volume(&vault, config.id, member.volume_id)?;
    assert!(drained.complete, "{drained:?}");
    for file in files {
        assert_eq!(vault.volume_placement(config.id, file)?, None);
    }
    Ok(())
}

#[test]
fn new_volume_file_does_not_scan_retained_history() -> TestResult {
    if isolated(
        "sync::engine::write_amplification_tests::new_volume_file_does_not_scan_retained_history",
    )? {
        return Ok(());
    }
    let mut scans = Vec::new();
    for files_count in [8u64, 64] {
        let root = tempfile::tempdir()?;
        let path = root.path().canonicalize()?;
        let vault = Vault::create(path.join("vault"), "pw")?;
        let volumes = (0..4)
            .map(|index| {
                let path = path.join(format!("volume-{index}"));
                std::fs::create_dir(&path)?;
                let volume = cipherfs::core::storage::VolumeConfig::new(path);
                crate::sync::volumes::set_volume_capacity_for_testing(
                    &volume.path,
                    Some(64 * 1024 * 1024),
                )
                .unwrap();
                Ok(volume)
            })
            .collect::<std::io::Result<Vec<_>>>()?;
        let config = crate::sync::volumes::add_volume_store(
            &vault,
            volumes,
            1,
            cipherfs::core::ObjectNameEncoding::CURRENT,
        )?;
        let store = crate::sync::open_store_for_vault(&vault, &config.location)?;
        let engine = VaultSyncEngine::new(&vault, store.as_ref());
        for index in 0..files_count {
            vault.write_file(&format!("history-{index}"), &vec![index as u8; 1024])?;
            engine.synchronize()?;
        }
        let measurement = WorkMeasurement::begin_thread()?;
        vault.write_file("new-file", &[255; 1024])?;
        engine.synchronize()?;
        let work = measurement.finish();
        println!(
            "volume_new_file: history_files_count={files_count} work_counters={}",
            serde_json::to_string(&work)?
        );
        assert_eq!(vault.read_file("new-file")?, vec![255; 1024]);
        scans.push(work.metadata_scan_row_read_count);
    }
    assert!(
        scans[1] <= scans[0] * 2 + 100,
        "one new file scans growing unrelated retained history: {scans:?}"
    );
    Ok(())
}
