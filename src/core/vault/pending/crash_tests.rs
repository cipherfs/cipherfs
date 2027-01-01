use super::*;

#[test]
fn pending_crash_child() -> Result<()> {
    let Some(path) = std::env::var_os("CIPHERFS_PENDING_CRASH_VAULT_PATH") else {
        return Ok(());
    };
    let vault = Vault::open(path, "password")?;
    let staged = vault
        .prepare_write("body")?
        .read_from_reader(std::io::Cursor::new(b"durable crash recovery body"))?;
    vault.commit_write_deferred(staged)?;
    crash_checkpoint("receipt_returned");
    vault.flush_pending_records()?;
    panic!("Pending crash boundary was not reached");
}

#[test]
fn pending_receipt_survives_all_crash_points() -> Result<()> {
    for point in [
        "after_content_durable",
        "before_pending_commit",
        "after_pending_commit",
        "receipt_returned",
        "before_seal_commit",
        "after_seal_commit",
    ] {
        let root = tempfile::tempdir()?;
        let path = root.path().join("source");
        let source = Vault::create(&path, "password")?;
        let pending = PendingDevice::new("pending-crash-peer")?;
        let enrollment = source.enroll_device(&pending.request()?)?;
        let peer = pending.complete(
            root.path().join("peer"),
            "password",
            &enrollment,
            crate::core::LogicalArtifactLimits::default(),
        )?;
        let before = source.local_frontier()?;
        source.close()?;
        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "core::vault::pending::crash_tests::pending_crash_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("CIPHERFS_PENDING_CRASH_VAULT_PATH", &path)
            .env("CIPHERFS_PENDING_CRASH_POINT", point)
            .output()?;
        assert_eq!(
            output.status.code(),
            Some(86),
            "Crash point {point}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let source = Vault::open(&path, "password")?;
        let committed = !matches!(point, "after_content_durable" | "before_pending_commit");
        let sealed = point == "after_seal_commit";
        assert_eq!(source.exists("body")?, committed, "{point}");
        assert_eq!(
            source.pending_record_count()?,
            u64::from(committed && !sealed),
            "{point}"
        );
        if !sealed {
            assert_eq!(source.local_frontier()?, before, "{point}");
        }
        assert_eq!(
            source.fsck(true)?.version_count,
            u64::from(committed),
            "{point}"
        );
        source.flush_pending_records()?;
        assert_eq!(source.flush_pending_records()?, 0);
        for (_, bytes) in source.export_segments_since(&[])? {
            peer.import_segment(&bytes)?;
        }
        if point == "receipt_returned" {
            let units = source.content_units("body")?;
            assert_eq!(units.len(), 1);
            assert!(source.pending_remote_packs(8)?.is_empty());
            let inner = source.lock_inner()?;
            assert_eq!(inner.db.read()?.row_count(Table::OpenStagingPacks)?, 1);
            assert!(!path.join("storage/units").exists());
            assert!(inner.cas.has_cached_chunk(&units[0])?);
        }
        if committed {
            assert_eq!(source.read_file("body")?, b"durable crash recovery body");
            while source.flush_remote_pack(true)?.is_some() {}
            for (_, bytes) in source.export_segments_since(&[])? {
                peer.import_segment(&bytes)?;
            }
            peer.add_content_source(source.cached_ciphertext_source()?)?;
            assert_eq!(peer.fetch_missing_content()?.missing_units, 0);
            assert_eq!(peer.read_file("body")?, b"durable crash recovery body");
        }
        assert_eq!(peer.fsck(true)?.version_count, u64::from(committed));
        let final_frontier = source.local_frontier()?;
        source.close()?;
        let source = Vault::open(&path, "password")?;
        assert_eq!(source.local_frontier()?, final_frontier, "{point}");
        assert_eq!(source.fsck(true)?.version_count, u64::from(committed));
    }
    Ok(())
}

#[test]
fn mkdir_crash_child() -> Result<()> {
    let Some(path) = std::env::var_os("CIPHERFS_PENDING_MKDIR_PATH") else {
        return Ok(());
    };
    let vault = Vault::open(path, "password")?;
    vault.lock_inner()?.publisher_signal.stop();
    let mut options = vault.write_options()?;
    options.publisher.publish_window_ms = 0;
    vault.set_write_options(options)?;
    let staged = vault
        .prepare_write("body")?
        .read_from_reader(std::io::Cursor::new(b"body"))?;
    vault.commit_write_deferred(staged)?;
    assert_eq!(vault.pending_record_count()?, 1);
    vault.create_directory("directory")?;
    panic!("Combined publication crash point was not reached");
}

#[test]
fn mkdir_and_pending_seal_recover_at_the_same_durable_boundary() -> Result<()> {
    for point in ["before_seal_commit", "after_seal_commit"] {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        let before = vault.local_frontier()?;
        vault.close()?;
        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "core::vault::pending::crash_tests::mkdir_crash_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("CIPHERFS_PENDING_MKDIR_PATH", root.path())
            .env("CIPHERFS_PENDING_CRASH_POINT", point)
            .output()?;
        assert_eq!(
            output.status.code(),
            Some(86),
            "{point}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let vault = Vault::open(root.path(), "password")?;
        let committed = point == "after_seal_commit";
        assert_eq!(vault.pending_record_count()?, u64::from(!committed));
        assert_eq!(vault.get_entry_info("directory").is_ok(), committed);
        assert_eq!(vault.read_file("body")?, b"body");
        assert_eq!(
            vault.fsck(true)?.version_count,
            if committed { 2 } else { 1 }
        );
        if !committed {
            assert_eq!(vault.local_frontier()?, before);
        }
        vault.close()?;
    }
    Ok(())
}

#[test]
fn buffered_receipt_crash_child() -> Result<()> {
    let Some(path) = std::env::var_os("CIPHERFS_BUFFERED_RECEIPT_VAULT_PATH") else {
        return Ok(());
    };
    let source = Vault::open(path, "password")?;
    let file = source.open_file_handle_with_options("body", true, true, true)?;
    file.write_range(0, b"durable buffered receipt")?;
    file.fsync()?;
    std::process::exit(86);
}

#[test]
fn buffered_fsync_receipt_survives_process_exit_without_publication() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("source");
    let source = Vault::create(&path, "password")?;
    let before = source.local_frontier()?;
    source.close()?;
    let output = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "core::vault::pending::crash_tests::buffered_receipt_crash_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CIPHERFS_BUFFERED_RECEIPT_VAULT_PATH", &path)
        .output()?;
    assert_eq!(
        output.status.code(),
        Some(86),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let source = Vault::open(&path, "password")?;
    assert_eq!(source.read_file("body")?, b"durable buffered receipt");
    assert_eq!(source.local_frontier()?, before);
    assert!(source.pending_record_count()? > 0);
    assert_eq!(source.fsck(true)?.missing_unit_count, 0);
    source.flush_pending_records()?;
    assert_eq!(source.pending_record_count()?, 0);
    assert!(source.local_frontier()?[0].seq > before[0].seq);
    Ok(())
}
