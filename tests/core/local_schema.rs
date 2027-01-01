//! Local database ownership and bounded open work use real durable vaults.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use cipherfs::core::Vault;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

// Work counters include every thread in this process, including audit workers.
// Keep the entire fixture lifetime outside every other measurement scope.
static FIXTURE_LOCK: Mutex<()> = Mutex::new(());

fn exclusive_fixture() -> MutexGuard<'static, ()> {
    FIXTURE_LOCK
        .lock()
        .unwrap_or_else(|error| error.into_inner())
}

#[test]
fn object_scale_and_staging_tables_are_present() -> Result<(), Box<dyn std::error::Error>> {
    use redb::ReadableDatabase;
    let _fixture = exclusive_fixture();
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "schema-password")?;
    vault.close()?;
    let database = redb::Database::open(root.path().join("metadata.redb"))?;
    let read = database.begin_read()?;
    for name in [
        "packs",
        "pack_ids",
        "pack_slots",
        "open_staging_packs",
        "open_staging_units",
    ] {
        read.open_table(redb::TableDefinition::<&[u8], &[u8]>::new(name))?;
    }
    Ok(())
}

fn database_paths(root: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut pending = vec![root.to_path_buf()];
    let mut databases = Vec::new();
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(directory)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            assert!(!kind.is_symlink(), "A fresh vault contains a symbolic link");
            if kind.is_dir() {
                pending.push(entry.path());
            } else if entry
                .path()
                .extension()
                .is_some_and(|value| value == "redb")
            {
                databases.push(
                    entry
                        .path()
                        .strip_prefix(root)
                        .map_err(std::io::Error::other)?
                        .to_path_buf(),
                );
            }
        }
    }
    databases.sort();
    Ok(databases)
}

#[test]
fn one_local_database_survives_replacement_delete_and_reopen() -> cipherfs::core::Result<()> {
    let _fixture = exclusive_fixture();
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("vault");
    let vault = Vault::create(&path, "local-schema-password")?;
    vault.write_file("first", b"original authenticated content")?;
    vault.write_file("second", b"independently retained content")?;
    vault.write_file("first", b"replacement authenticated content")?;
    vault.delete_file("second")?;
    vault.close()?;

    let vault = Vault::open(&path, "local-schema-password")?;
    assert_eq!(
        vault.read_file("first")?,
        b"replacement authenticated content"
    );
    assert!(vault.read_file("second").is_err());
    vault.write_file("third", b"content committed after reopen")?;
    vault.close()?;

    let vault = Vault::open(&path, "local-schema-password")?;
    assert_eq!(
        vault.read_file("first")?,
        b"replacement authenticated content"
    );
    assert_eq!(vault.read_file("third")?, b"content committed after reopen");
    vault.close()?;
    assert_eq!(
        database_paths(&path)?,
        vec![PathBuf::from("metadata.redb")],
        "All durable local metadata and ciphertext indices must share one database"
    );
    Ok(())
}

#[test]
fn enrolled_device_uses_the_same_local_database_on_create_and_reopen() -> cipherfs::core::Result<()>
{
    let _fixture = exclusive_fixture();
    let directory = tempfile::tempdir()?;
    let first = Vault::create(directory.path().join("first"), "first-password")?;
    let pending = cipherfs::core::vault::PendingDevice::new("single-database-peer")?;
    let bundle = first.enroll_device(&pending.request()?)?;
    let path = directory.path().join("peer");
    let peer = pending.complete(
        &path,
        "peer-password",
        &bundle,
        cipherfs::core::LogicalArtifactLimits::default(),
    )?;
    peer.write_file("enrolled", b"durable enrolled device content")?;
    peer.close()?;
    let peer = Vault::open(&path, "peer-password")?;
    assert_eq!(
        peer.read_file("enrolled")?,
        b"durable enrolled device content"
    );
    peer.close()?;
    first.close()?;
    assert_eq!(database_paths(&path)?, vec![PathBuf::from("metadata.redb")]);
    Ok(())
}

#[cfg(feature = "work-metrics")]
#[test]
fn local_open_work_is_independent_of_retained_entries() -> cipherfs::core::Result<()> {
    use cipherfs::core::work_metrics::WorkMeasurement;

    let _fixture = exclusive_fixture();
    let directory = tempfile::tempdir()?;
    let mut observations = Vec::new();
    for count in [8_usize, 64, 128] {
        let path = directory.path().join(format!("n-{count:03}"));
        let vault = Vault::create(&path, "bounded-open-password")?;
        // Keep the signed source shape fixed while the retained entry count varies.
        // close() flushes the complete tail; the wall-clock worker must not split it.
        let mut options = vault.write_options()?;
        options.publisher.publish_window_ms = 60_000;
        vault.set_write_options(options)?;
        for index in 0..count {
            vault.write_file(&format!("items/{index}"), &[index as u8; 32])?;
        }
        // Finish staging recovery work before measuring retained-entry lookup.
        while vault.flush_remote_pack(true)?.is_some() {}
        vault.close()?;
        let measurement = WorkMeasurement::begin()?;
        let vault = Vault::open(&path, "bounded-open-password")?;
        observations.push(measurement.finish());
        assert_eq!(vault.read_file("items/0")?, [0; 32]);
        assert_eq!(
            vault.read_file(&format!("items/{}", count - 1))?,
            [(count - 1) as u8; 32]
        );
        vault.close()?;
    }
    assert_eq!(
        observations[0], observations[1],
        "Opening additional retained entries must not scan their metadata or ciphertext indices"
    );
    assert_eq!(
        observations[0], observations[2],
        "Opening across a retained-entry count encoding boundary must keep the same work"
    );
    for observation in observations {
        assert_eq!(observation.non_audit_redb_commit_count(), 0);
        assert_eq!(observation.pack_fsync_count, 0);
    }
    Ok(())
}

#[cfg(feature = "work-metrics")]
#[test]
fn single_unit_receipt_uses_one_business_commit() -> cipherfs::core::Result<()> {
    use cipherfs::core::work_metrics::WorkMeasurement;

    let _fixture = exclusive_fixture();
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("vault");
    let vault = Vault::create(&path, "atomic-local-receipt-password")?;
    let measurement = WorkMeasurement::begin()?;
    vault.write_file("unit", &[37; 32])?;
    let work = measurement.finish();
    assert_eq!(vault.read_file("unit")?, [37; 32]);
    vault.close()?;
    let vault = Vault::open(&path, "atomic-local-receipt-password")?;
    assert_eq!(vault.read_file("unit")?, [37; 32]);
    vault.close()?;
    println!(
        "{}",
        serde_json::json!({"kind":"result","result":{
            "code":"single_unit_receipt_work_observed",
            "measurement_scope":"one existing file-API write with default audit off; not object-API or scale acceptance",
            "work":work,
            "non_audit_redb_commit_count":work.non_audit_redb_commit_count()
        },"trace":{}})
    );
    assert_eq!(work.pack_fsync_count, 1);
    assert_eq!(work.non_audit_redb_commit_count(), 1);
    Ok(())
}

#[cfg(feature = "work-metrics")]
#[test]
fn imported_occurrences_share_one_business_commit() -> cipherfs::core::Result<()> {
    use cipherfs::core::{index::ImportOutcome, work_metrics::WorkMeasurement};
    let _fixture = exclusive_fixture();
    let directory = tempfile::tempdir()?;
    let source = Vault::create(directory.path().join("source"), "import-reference-password")?;
    let pending = cipherfs::core::vault::PendingDevice::new("import-reference-peer")?;
    let bundle = source.enroll_device(&pending.request()?)?;
    let peer_path = directory.path().join("peer");
    let peer = pending.complete(
        &peer_path,
        "peer-password",
        &bundle,
        cipherfs::core::LogicalArtifactLimits::default(),
    )?;
    let known = peer
        .local_frontier()?
        .into_iter()
        .map(|position| (position.device, position.seq))
        .collect::<Vec<_>>();
    for (_, bytes) in source.export_segments_since(&known)? {
        assert_eq!(peer.import_segment(&bytes)?, ImportOutcome::Imported);
    }
    source.write_file("imported", &[69; 32])?;
    let known = peer
        .local_frontier()?
        .into_iter()
        .map(|position| (position.device, position.seq))
        .collect::<Vec<_>>();
    let segments = source.export_segments_since(&known)?;
    assert_eq!(segments.len(), 1);
    let measurement = WorkMeasurement::begin()?;
    assert_eq!(
        peer.import_segment(&segments[0].1)?,
        ImportOutcome::Imported
    );
    let work = measurement.finish();
    println!(
        "{}",
        serde_json::json!({"kind":"result","result":{
        "code":"import_reference_commit_work_observed",
        "measurement_scope":"one accepted single-unit segment import with default audit off; ciphertext fetch and body checks excluded",
        "non_audit_redb_commit_count":work.non_audit_redb_commit_count(),"work":work
    },"trace":{}})
    );
    assert_eq!(work.non_audit_redb_commit_count(), 1);
    assert_eq!(work.metadata_commit_count, 1);
    assert_eq!(work.cas_commit_count, 0);
    assert_eq!(work.pack_fsync_count, 0);
    peer.add_content_source(source.cached_ciphertext_source()?)?;
    assert_eq!(peer.read_file("imported")?, [69; 32]);
    peer.close()?;
    let peer = Vault::open(&peer_path, "peer-password")?;
    assert_eq!(peer.read_file("imported")?, [69; 32]);
    peer.close()?;
    source.close()?;
    Ok(())
}

#[cfg(feature = "work-metrics")]
#[test]
fn shared_metadata_and_range_mutations_use_one_business_commit() -> cipherfs::core::Result<()> {
    use cipherfs::core::work_metrics::WorkMeasurement;
    let _fixture = exclusive_fixture();
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("shared-mutations");
    let vault = Vault::create(&path, "shared-mutation-password")?;
    vault.write_file("source", &[69; 32])?;
    let original = vault.head("source")?.version;
    let mut observations = Vec::new();
    for operation in [
        "copy",
        "mtime",
        "move",
        "restore",
        "directory_rename",
        "batch_move",
        "range_patch",
        "truncate",
    ] {
        let measurement = WorkMeasurement::begin()?;
        match operation {
            "copy" => vault.copy_file("source", "copied")?,
            "mtime" => vault.set_mtime("source", 123456789)?,
            "move" => vault.move_file("copied", "nested/copied")?,
            "restore" => {
                vault.restore_version(&original)?;
            }
            "directory_rename" => vault.rename_directory("nested", "renamed", false)?,
            "batch_move" => {
                assert_eq!(
                    vault.move_files_batch(&[
                        ("source", "source-new"),
                        ("renamed/copied", "copied-new")
                    ])?,
                    2
                );
            }
            "range_patch" => vault.write_range("source-new", 4, &[7; 4])?,
            "truncate" => vault.truncate_file("source-new", 16)?,
            _ => unreachable!(),
        }
        observations.push((operation, measurement.finish()));
    }
    let mut expected = [69; 16];
    expected[4..8].fill(7);
    assert_eq!(vault.read_file("source-new")?, expected);
    assert_eq!(vault.read_file("copied-new")?, [69; 32]);
    vault.close()?;
    let vault = Vault::open(&path, "shared-mutation-password")?;
    assert_eq!(vault.read_file("source-new")?, expected);
    assert_eq!(vault.read_file("copied-new")?, [69; 32]);
    vault.close()?;
    println!(
        "{}",
        serde_json::json!({"kind":"result","result":{"code":"shared_mutation_commit_work_observed","measurement_scope":"eight existing shared metadata/range operations with AuditOff; authenticated reads and reopen outside every measurement","observations":observations.iter().map(|(operation,work)|serde_json::json!({"operation":operation,"non_audit_redb_commit_count":work.non_audit_redb_commit_count(),"work":work})).collect::<Vec<_>>()},"trace":{}})
    );
    for (operation, work) in observations {
        assert_eq!(
            work.non_audit_redb_commit_count(),
            1,
            "Unexpected business commit count for {operation}"
        );
        assert_eq!(
            work.cas_commit_count, 0,
            "Unexpected separate CAS commit for {operation}"
        );
        assert_eq!(work.metadata_commit_count, 1);
    }
    Ok(())
}

#[cfg(feature = "work-metrics")]
#[test]
fn local_mutations_update_occurrences_in_one_business_commit() -> cipherfs::core::Result<()> {
    use cipherfs::core::work_metrics::WorkMeasurement;
    let _fixture = exclusive_fixture();
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("local-mutations");
    let v = Vault::create(&path, "local-mutation-password")?;
    v.set_local_only_patterns(&["local/**".into()])?;
    v.write_file("shared", &[69; 32])?;
    v.write_file("local/original", &[37; 32])?;
    let mut observations = Vec::new();
    for operation in [
        "copy_new",
        "copy_overwrite",
        "mtime",
        "move",
        "write_replace",
        "range_patch",
        "truncate",
        "delete_copy",
    ] {
        let measurement = WorkMeasurement::begin()?;
        match operation {
            "copy_new" => v.copy_file("shared", "local/copied")?,
            "copy_overwrite" => v.copy_file_with_overwrite("shared", "local/original", true)?,
            "mtime" => v.set_mtime("local/copied", 123456789)?,
            "move" => v.move_file("local/copied", "local/moved")?,
            "write_replace" => v.write_file("local/moved", &[41; 32])?,
            "range_patch" => v.write_range("local/moved", 4, &[7; 4])?,
            "truncate" => v.truncate_file("local/moved", 16)?,
            "delete_copy" => v.delete_file("local/original")?,
            _ => unreachable!(),
        }
        observations.push((operation, measurement.finish()));
    }
    let mut expected = [41; 16];
    expected[4..8].fill(7);
    assert_eq!(v.read_file("local/moved")?, expected);
    assert_eq!(v.read_file("shared")?, [69; 32]);
    assert!(!v.exists("local/original")?);
    v.close()?;
    let v = Vault::open(&path, "local-mutation-password")?;
    assert_eq!(v.read_file("local/moved")?, expected);
    assert!(v.head("local/moved")?.local_only);
    v.close()?;
    println!(
        "{}",
        serde_json::json!({"kind":"result","result":{"code":"local_mutation_commit_work_observed","measurement_scope":"eight local-only operations with default AuditOff; authenticated reads and reopen outside every measurement","observations":observations.iter().map(|(operation,work)|serde_json::json!({"operation":operation,"non_audit_redb_commit_count":work.non_audit_redb_commit_count(),"work":work})).collect::<Vec<_>>()},"trace":{}})
    );
    for (operation, work) in observations {
        assert_eq!(
            work.non_audit_redb_commit_count(),
            1,
            "Unexpected local business commit count for {operation}"
        );
        assert_eq!(work.cas_commit_count, 0);
        assert_eq!(work.metadata_commit_count, 1);
    }
    Ok(())
}

#[cfg(feature = "work-metrics")]
#[test]
fn transient_reads_and_handles_do_not_commit_metadata() -> cipherfs::core::Result<()> {
    use cipherfs::core::work_metrics::WorkMeasurement;
    let _fixture = exclusive_fixture();
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("runtime-pins");
    let v = Vault::create(&path, "runtime-pin-password")?;
    v.set_local_only_patterns(&["local".into()])?;
    v.write_file("shared", &[69; 32])?;
    v.write_file("local", &[37; 32])?;
    let mut shared = None;
    let mut local = None;
    let mut observations = Vec::new();
    for operation in [
        "shared_read",
        "local_read",
        "open_shared_handle",
        "close_shared_handle",
        "open_local_handle",
        "close_local_handle",
    ] {
        let measurement = WorkMeasurement::begin()?;
        match operation {
            "shared_read" => {
                assert_eq!(v.read_file("shared")?, [69; 32]);
                v.collect_closed_file_handles()?;
            }
            "local_read" => {
                assert_eq!(v.read_file("local")?, [37; 32]);
                v.collect_closed_file_handles()?;
            }
            "open_shared_handle" => {
                shared = Some(v.open_file_handle_with_options("shared", false, false, false)?);
            }
            "close_shared_handle" => {
                drop(shared.take());
                v.collect_closed_file_handles()?;
            }
            "open_local_handle" => {
                local = Some(v.open_file_handle_with_options("local", false, false, false)?);
            }
            "close_local_handle" => {
                drop(local.take());
                v.collect_closed_file_handles()?;
            }
            _ => unreachable!(),
        }
        observations.push((operation, measurement.finish()));
    }
    v.close()?;
    let v = Vault::open(&path, "runtime-pin-password")?;
    assert_eq!(v.read_file("shared")?, [69; 32]);
    assert_eq!(v.read_file("local")?, [37; 32]);
    v.close()?;
    println!(
        "{}",
        serde_json::json!({"kind":"result","result":{"code":"runtime_pin_work_observed","measurement_scope":"cached shared/local reads and handle open/close with default AuditOff; explicit closed-handle sweep included; reopen outside measurements","observations":observations.iter().map(|(operation,work)|serde_json::json!({"operation":operation,"non_audit_redb_commit_count":work.non_audit_redb_commit_count(),"work":work})).collect::<Vec<_>>()},"trace":{}})
    );
    for (operation, work) in observations {
        assert_eq!(
            work.non_audit_redb_commit_count(),
            0,
            "Unexpected commit for {operation}"
        );
        assert_eq!(work.cas_write_transaction_count, 0);
        assert_eq!(work.metadata_write_transaction_count, 0);
        assert_eq!(work.pack_fsync_count, 0);
    }
    Ok(())
}

#[cfg(feature = "work-metrics")]
#[test]
fn authority_loading_ignores_non_authority_records() -> cipherfs::core::Result<()> {
    use cipherfs::core::work_metrics::WorkMeasurement;
    let _fixture = exclusive_fixture();
    let directory = tempfile::tempdir()?;
    let mut observations = Vec::new();
    for unrelated_record_count in [8, 64] {
        let path = directory
            .path()
            .join(format!("authority-{unrelated_record_count}"));
        let v = Vault::create(&path, "authority-index-password")?;
        v.write_file("body", b"superseded non-authority fixture")?;
        let superseded = v.head("body")?.version;
        v.write_file("body", b"authority input selection fixture")?;
        v.flush_pending_records()?;
        let own = v.device_id()?;
        if let Some(tip) = v
            .local_frontier()?
            .into_iter()
            .find(|tip| tip.device == own)
        {
            v.mark_published(tip.seq)?;
        }
        v.rotate_recovery_key()?;
        for _ in 0..unrelated_record_count {
            assert!(v.purge_version(&superseded)?.is_some());
        }
        let measured = WorkMeasurement::begin()?;
        assert_eq!(v.repair_member_epoch_keys()?, 0);
        let work = measured.finish();
        observations.push((unrelated_record_count, work));
        assert_eq!(v.read_file("body")?, b"authority input selection fixture");
        v.close()?;
        let v = Vault::open(&path, "authority-index-password")?;
        assert_eq!(v.read_file("body")?, b"authority input selection fixture");
        v.close()?;
    }
    println!(
        "{}",
        serde_json::json!({"kind":"result","result":{"code":"authority_input_work_observed","measurement_scope":"current epoch-key repair query with 8/64 unrelated signed retirement records; body authentication and reopen outside measurements","observations":observations.iter().map(|(count,work)|serde_json::json!({"unrelated_record_count":count,"work":work,"non_audit_redb_commit_count":work.non_audit_redb_commit_count()})).collect::<Vec<_>>()},"trace":{}})
    );
    assert_eq!(
        observations[0].1, observations[1].1,
        "Authority loading must not enumerate unrelated non-authority records"
    );
    for (_, work) in observations {
        assert_eq!(work.non_audit_redb_commit_count(), 0);
    }
    Ok(())
}
