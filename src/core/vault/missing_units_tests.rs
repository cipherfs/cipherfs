// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;
use crate::core::LogicalArtifactLimits;

#[cfg(feature = "work-metrics")]
#[test]
fn verified_enrollment_prefix_import_does_not_replay_existing_files() -> Result<()> {
    let name = "core::vault::missing_units_tests::verified_enrollment_prefix_import_does_not_replay_existing_files";
    if std::env::var("CIPHERFS_ENROLLMENT_IMPORT_CHILD").as_deref() != Ok(name) {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", name, "--nocapture", "--test-threads=1"])
            .env("CIPHERFS_ENROLLMENT_IMPORT_CHILD", name)
            .output()?;
        println!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let mut observations = Vec::new();
    for count in [16, 128, 1024] {
        let source = Vault::create(root.path().join(format!("source-{count}")), "password")?;
        for index in 0..count {
            source.write_file(&format!("objects/{index:05}"), b"retained")?;
        }
        let pending = PendingDevice::new("prefix-reader")?;
        let bundle = source.enroll_device(&pending.request()?)?;
        let path = root.path().join(format!("reader-{count}"));
        let reader =
            pending.complete(&path, "password", &bundle, LogicalArtifactLimits::default())?;
        let (last, prefix) = bundle
            .authority_segments
            .split_last()
            .ok_or_else(|| Error::Corrupted("Missing enrollment prefix".into()))?;
        for bytes in prefix {
            reader.import_segment(bytes)?;
        }
        let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        reader.import_segment(last)?;
        let work = measurement.finish();
        println!(
            "{}",
            serde_json::json!({"kind":"result","result":{"code":"verified_enrollment_import_work_observed","object_count":count,"work":work},"trace":{}})
        );
        // Enrollment carries authority only; file history arrives by ordinary exchange.
        assert!(reader.list_file_entries("")?.is_empty());
        let mut pending: Vec<_> = source
            .export_segments_since(&[])?
            .into_iter()
            .map(|(_, bytes)| bytes)
            .collect();
        while !pending.is_empty() {
            let mut deferred = Vec::new();
            for bytes in &pending {
                match reader.import_segment(bytes)? {
                    crate::core::ImportOutcome::Deferred { .. } => deferred.push(bytes.clone()),
                    crate::core::ImportOutcome::Rejected(reason) => {
                        return Err(Error::Corrupted(reason));
                    }
                    _ => {}
                }
            }
            assert!(deferred.len() < pending.len(), "exchange made no progress");
            pending = deferred;
        }
        assert_eq!(reader.list_file_entries("")?.len(), count);
        assert_eq!(reader.head("objects/00000")?.size, 8);
        reader.close()?;
        let reader = Vault::open(&path, "password")?;
        assert_eq!(reader.head(&format!("objects/{:05}", count - 1))?.size, 8);
        observations.push(work);
    }
    for work in &observations {
        assert!(
            work.metadata_decrypted_row_count < 256,
            "Importing a previously verified authority source must not replay file history"
        );
        assert_eq!(
            work.metadata_decrypted_row_count,
            observations[0].metadata_decrypted_row_count
        );
    }
    Ok(())
}

fn missing(vault: &Vault) -> Result<u64> {
    let inner = vault.lock_inner()?;
    crate::core::storage::missing_units::count_missing(&inner.db.read()?)
}

#[test]
fn missing_units_resume_signed_content_fetch_and_cache_eviction() -> Result<()> {
    let root = tempfile::tempdir()?;
    let source = Vault::create(root.path().join("source"), "password")?;
    let pending = PendingDevice::new("missing-unit-reader")?;
    let enrollment = source.enroll_device(&pending.request()?)?;
    let path = root.path().join("reader");
    let reader = pending.complete(
        &path,
        "password",
        &enrollment,
        LogicalArtifactLimits::default(),
    )?;
    reader.set_role(Role::Partial)?;
    let body = vec![0x49; 32_000];
    source.write_file("queued", &body)?;
    source.flush_pending_records()?;
    while source.flush_remote_pack(true)?.is_some() {}
    source.publish_sync_position()?;
    source.flush_pending_records()?;
    assert_eq!(
        missing(&source)?,
        0,
        "A staged local write must publish its cache location and queue removal together"
    );
    let frontier = reader
        .local_frontier()?
        .into_iter()
        .map(|p| (p.device, p.seq))
        .collect::<Vec<_>>();
    for (_, bytes) in source.export_segments_since(&frontier)? {
        reader.import_segment(&bytes)?;
    }
    assert_eq!(missing(&reader)?, 1);
    reader.close()?;
    let reader = Vault::open(&path, "password")?;
    assert_eq!(
        missing(&reader)?,
        1,
        "Missing content must remain queued across reopen"
    );
    reader.set_content_source(source.cached_ciphertext_source()?)?;
    assert_eq!(reader.read_file("queued")?, body);
    assert_eq!(missing(&reader)?, 0);
    let mut policy = reader.local_content_policy()?;
    policy.read_cache_max_bytes = 0;
    reader.set_local_content_policy(&policy)?;
    assert!(reader.evict_read_cache()?.evicted_units > 0);
    assert_eq!(
        missing(&reader)?,
        1,
        "Eviction must requeue retained shared content"
    );
    reader.set_role(Role::Full)?;
    reader.fetch_missing_content()?;
    assert_eq!(missing(&reader)?, 0);
    assert_eq!(reader.read_file("queued")?, body);
    Ok(())
}

#[cfg(feature = "work-metrics")]
#[test]
fn normal_member_enrollment_preserves_derived_history_without_replay() -> Result<()> {
    let name = "core::vault::missing_units_tests::normal_member_enrollment_preserves_derived_history_without_replay";
    if std::env::var("CIPHERFS_ENROLLMENT_WORK_CHILD").as_deref() != Ok(name) {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", name, "--nocapture", "--test-threads=1"])
            .env("CIPHERFS_ENROLLMENT_WORK_CHILD", name)
            .output()?;
        println!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let mut observations = Vec::new();
    for count in [16, 128, 1024] {
        let path = root.path().join(format!("enrollment-{count}"));
        let source = Vault::create(&path, "password")?;
        for index in 0..count {
            source.write_file(&format!("objects/{index:05}"), b"retained")?;
        }
        source.flush_pending_records()?;
        let pending = PendingDevice::new("fresh-enrollment")?;
        let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        let enrollment = source.enroll_device(&pending.request()?)?;
        let work = measurement.finish();
        println!(
            "{}",
            serde_json::json!({"kind":"result","result":{"code":"fresh_enrollment_work_observed","object_count":count,"work":work},"trace":{}})
        );
        assert_eq!(enrollment.member.device, pending.request()?.device);
        assert_eq!(
            source.read_file(&format!("objects/{:05}", count - 1))?,
            b"retained"
        );
        source.close()?;
        let source = Vault::open(&path, "password")?;
        assert_eq!(source.read_file("objects/00000")?, b"retained");
        observations.push(work);
    }
    for work in &observations {
        assert!(
            work.metadata_decrypted_row_count < 256,
            "Fresh enrollment must not replay file history"
        );
        assert_eq!(
            work.metadata_decrypted_row_count,
            observations[0].metadata_decrypted_row_count
        );
    }
    Ok(())
}
