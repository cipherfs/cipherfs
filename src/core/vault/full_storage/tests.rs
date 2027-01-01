use super::*;

type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

#[test]
fn full_write_batch_flushes_and_mirrors_a_short_open_pack() -> TestResult {
    let root = tempfile::tempdir()?;
    let vault_path = root.path().join("vault");
    let volume = root.path().join("disk");
    std::fs::create_dir(&volume)?;
    let vault = Vault::create(&vault_path, "pw")?;
    vault.configure_full_storage(std::slice::from_ref(&volume), 1)?;
    let body = b"a short batch tail that has not reached the pack target";
    vault.write_file("body", body)?;
    assert!(vault.staged_bytes()? > 0);

    vault.flush_full_write_batch()?;
    assert_eq!(vault.staged_bytes()?, 0);
    vault.flush_full_write_batch()?;
    vault.close()?;
    assert_eq!(Vault::open(&vault_path, "pw")?.read_file("body")?, body);
    Ok(())
}

#[test]
fn full_flush_waits_for_the_active_mirror_even_after_it_claims_pending_work() -> TestResult {
    let root = tempfile::tempdir()?;
    let vault = Arc::new(Vault::create(root.path(), "pw")?);
    let io = vault.lock_inner()?.full_storage_io.clone();
    let mirror = io.lock().map_err(|_| Error::Aborted)?;
    assert!(!vault.lock_inner()?.full_storage_pending);
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let waiting = Arc::clone(&vault);
    let worker = std::thread::spawn(move || {
        let _ = started_tx.send(());
        let _ = done_tx.send(waiting.flush_full_storage());
    });
    started_rx.recv()?;
    let before_release = done_rx.recv_timeout(std::time::Duration::from_millis(100));
    drop(mirror);
    assert!(matches!(
        before_release,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
    ));
    done_rx.recv()??;
    worker.join().map_err(|_| Error::Aborted)?;
    Ok(())
}

#[test]
fn partial_staging_waits_for_a_full_peers_configured_copies() -> TestResult {
    let root = tempfile::tempdir()?;
    let writer = Vault::create(root.path().join("writer"), "pw")?;
    writer.set_role(Role::Partial)?;
    let store = root.path().join("later-store");
    std::fs::create_dir(&store)?;
    writer.add_store(StoreConfig::new(
        StoreId::random(),
        StoreLocation::Directory {
            path: store,
            cloud_folder: false,
        },
    ))?;
    let pending = PendingDevice::new("full peer")?;
    let enrollment = writer.enroll_device(&pending.request()?)?;
    let reader = pending.complete(
        root.path().join("reader"),
        "pw",
        &enrollment,
        Default::default(),
    )?;
    let volumes = [root.path().join("disk-a"), root.path().join("disk-b")];
    for path in &volumes {
        std::fs::create_dir(path)?;
    }
    reader.configure_full_storage(&volumes, 2)?;
    let unavailable = root.path().join("offline");
    std::fs::rename(&volumes[1], &unavailable)?;

    let body = b"a partial writer retains this until full replication";
    writer.write_file("body", body)?;
    writer.flush_pending_records()?;
    let version = writer.head("body")?.version;
    let prepared = writer.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
    writer.flush_pending_records()?;
    for (_, bytes) in writer.export_segments_since(&[])? {
        reader.import_segment(&bytes)?;
    }
    reader.add_content_source(writer.cached_ciphertext_source()?)?;
    reader.fetch_missing_content()?;
    reader.publish_sync_position()?;
    reader.flush_pending_records()?;
    for (_, bytes) in reader.export_segments_since(&[])? {
        writer.import_segment(&bytes)?;
    }
    assert!(writer.version_durability(&version)?.full_devices.is_empty());
    let mut budget = writer.local_content_policy()?;
    budget.read_cache_max_bytes = 0;
    writer.set_local_content_policy(&budget)?;
    writer.evict_read_cache()?;
    assert!(writer.staged_bytes()? > 0);
    assert_eq!(writer.read_file("body")?, body);

    std::fs::rename(&unavailable, &volumes[1])?;
    reader.fetch_missing_content()?;
    let name = prepared.locator.pack.to_string();
    for volume in &volumes {
        assert!(
            prepared
                .locator
                .pack
                .matches_payload(&std::fs::read(volume.join(&name))?)
        );
    }
    assert_eq!(reader.cached_content_bytes()?, 0);
    reader.publish_sync_position()?;
    reader.flush_pending_records()?;
    for (_, bytes) in reader.export_segments_since(&[])? {
        writer.import_segment(&bytes)?;
    }
    budget.read_cache_max_bytes = 1024 * 1024;
    writer.set_local_content_policy(&budget)?;
    writer.evict_read_cache()?;
    assert_eq!(writer.staged_bytes()?, 0);
    assert!(writer.cached_content_bytes()? > 0);
    assert!(
        prepared
            .locator
            .pack
            .matches_payload(&writer.prepared_remote_pack_bytes(&prepared)?)
    );
    budget.read_cache_max_bytes = 0;
    writer.set_local_content_policy(&budget)?;
    writer.evict_read_cache()?;
    assert_eq!(writer.cached_content_bytes()?, 0);
    assert_eq!(
        writer.version_availability(&version)?,
        [Holder::Device(reader.device_id()?)]
    );
    assert_eq!(
        writer.version_durability(&version)?.full_devices,
        [reader.device_id()?]
    );
    Ok(())
}

#[test]
fn full_storage_reads_the_sealed_pack_after_the_legacy_copy_is_removed() -> TestResult {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "pw")?;
    let body = b"body kept in a full storage volume";
    vault.write_file("body", body)?;
    let prepared = vault.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
    assert_eq!(vault.staged_bytes()?, 0);
    assert!(
        root.path()
            .join("storage")
            .join(prepared.locator.pack.to_string())
            .is_file()
    );
    assert!(vault.stores()?.is_empty());

    assert_eq!(vault.read_file("body")?, body);
    vault.close()?;
    assert_eq!(Vault::open(root.path(), "pw")?.read_file("body")?, body);
    Ok(())
}

#[cfg(feature = "iroh-p2p")]
#[tokio::test]
async fn full_durability_survives_loss_of_the_entire_vault_directory() -> TestResult {
    use crate::sync::SyncedVault;
    let root = tempfile::tempdir()?;
    let original = root.path().join("original");
    let volumes = [root.path().join("disk-a"), root.path().join("disk-b")];
    for volume in &volumes {
        std::fs::create_dir(volume)?;
    }
    let (writer, recovery) = Vault::create_with_recovery_key(&original, "pw")?;
    let previous_device = writer.device_id()?;
    writer.configure_full_storage(&volumes, 2)?;
    let session = SyncedVault::new(writer.clone());
    let full = crate::core::DurabilityRequirement::FullDevices { count: 1 };
    let expected: [(&str, &[u8]); 3] = [
        ("empty", b""),
        ("first", b"first body on the Full volumes"),
        ("second", b"second body on the Full volumes"),
    ];
    for (path, bytes) in expected {
        writer.write_file(path, bytes)?;
        let version = writer.head(path)?.version;
        let status = session.wait_for_durability(version, full, 5_000).await?;
        assert_eq!(status.full_devices, [previous_device]);
        assert_eq!(writer.staged_bytes()?, 0);
    }
    writer.copy_file("first", "existing-body-new-log")?;
    let copied = writer.head("existing-body-new-log")?.version;
    assert_eq!(
        session
            .wait_for_durability(copied, full, 5_000)
            .await?
            .full_devices,
        [previous_device]
    );

    writer.write_file("local-only-wait", b"body left on the lost disk")?;
    let lost = writer.head("local-only-wait")?.version;
    let local = session
        .wait_for_durability(lost, crate::core::DurabilityRequirement::Local, 5_000)
        .await?;
    assert!(local.local_present && local.full_devices.is_empty());
    writer.flush_pending_records()?;
    writer.flush_full_storage()?;
    assert!(writer.staged_bytes()? > 0);
    let info = writer.init_info()?;
    session.close().await?;
    drop(writer);
    std::fs::remove_dir_all(&original)?;
    assert!(!original.exists());

    let rebuilt = Vault::rebuild_from_full_storage(
        &root.path().join("rebuilt"),
        "new-password",
        "rebuilt".into(),
        &info,
        &recovery,
        &volumes,
        Default::default(),
    )?;
    assert_ne!(rebuilt.device_id()?, previous_device);
    assert_eq!(rebuilt.role()?, Role::Full);
    assert!(rebuilt.stores()?.is_empty());
    for (path, bytes) in expected {
        assert_eq!(rebuilt.read_file(path)?, bytes);
    }
    assert_eq!(rebuilt.read_file("existing-body-new-log")?, expected[1].1);
    assert_eq!(rebuilt.head("local-only-wait")?.version, lost);
    assert!(matches!(
        rebuilt.read_file("local-only-wait"),
        Err(Error::ContentUnavailable)
    ));
    assert_eq!(rebuilt.fsck(true)?.missing_unit_count, 1);
    rebuilt.write_file("after-recovery", b"new device can write")?;
    assert_eq!(
        rebuilt.read_file("after-recovery")?,
        b"new device can write"
    );
    rebuilt.close()?;
    Ok(())
}

#[cfg(feature = "sync")]
#[test]
fn full_storage_volume_rebuilds_without_the_original_database() -> TestResult {
    use crate::sync::{
        DirectoryObjectStore, Fetch, ObjectStore, ObjectStoreLimits, VaultSyncEngine,
    };
    let temp = tempfile::tempdir()?;
    let fixture = std::env::var_os("CIPHERFS_FULL_STORAGE_FIXTURE_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| temp.path().join("fixture"));
    std::fs::create_dir(&fixture)?;
    let storage = fixture.join("store");
    std::fs::create_dir(&storage)?;
    let origin_path = fixture.join("origin");
    let (origin, recovery) = Vault::create_with_recovery_key(&origin_path, "pw")?;
    origin.configure_full_storage(std::slice::from_ref(&storage), 1)?;
    assert!(
        origin
            .add_store(StoreConfig::new(
                StoreId::random(),
                StoreLocation::Directory {
                    path: storage.clone(),
                    cloud_folder: false
                },
            ))
            .is_err()
    );
    let body = b"body recovered without the original metadata";
    origin.write_file("original", body)?;
    origin.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
    origin.move_file("original", "body")?;
    origin.flush_pending_records()?;
    origin.flush_full_storage()?;
    assert_eq!(origin.staged_bytes()?, 0);
    let descriptor =
        crate::sync::volumes::read_volume_descriptor(&storage)?.ok_or(Error::Aborted)?;
    assert_eq!(
        origin.volume_placement(descriptor.store_id, origin.head("body")?.file)?,
        None
    );
    assert!(origin.stores()?.is_empty());
    let info = origin.init_info()?;
    if std::env::var_os("CIPHERFS_FULL_STORAGE_FIXTURE_PATH").is_some() {
        std::fs::write(
            fixture.join("recovery-key.txt"),
            recovery.to_text().expose_secret(),
        )?;
        std::fs::write(
            fixture.join("init-info.json"),
            serde_json::to_vec(&serde_json::json!({
                "format": "cipherfs-init-info",
                "version": 1,
                "trust_anchor": info.trust_anchor,
                "stores": info.stores,
            }))?,
        )?;
        std::fs::write(fixture.join("expected-body"), body)?;
    }
    origin.close()?;
    std::fs::remove_file(origin_path.join("metadata.redb"))?;
    let store = Arc::new(DirectoryObjectStore::open(
        &storage,
        ObjectStoreLimits::default(),
    )?);
    let mut envelopes = store
        .list("r/", None, 100)?
        .entries
        .into_iter()
        .map(|entry| {
            let name = ObjectName::parse_checked(&entry.name)?;
            match store.get(&name)? {
                Fetch::Found(bytes) => Ok(bytes),
                Fetch::NotArrived => Err(Error::ContentUnavailable.into()),
            }
        })
        .collect::<std::result::Result<Vec<_>, Box<dyn std::error::Error>>>()?;
    crate::sync::archive_store::visit_suffix(store.as_ref(), &[], &mut |bytes| {
        envelopes.push(bytes.to_vec());
        Ok(())
    })?;
    let rebuilt = Vault::join_with_recovery_key(
        fixture.join("rebuilt"),
        "pw",
        "rebuilt",
        &info,
        &recovery,
        &envelopes,
        Default::default(),
    )?;
    rebuilt.set_role(crate::core::Role::Partial)?;
    VaultSyncEngine::new(&rebuilt, store.as_ref()).synchronize()?;
    crate::sync::register_store_content_source(&rebuilt, store)?;
    assert_eq!(rebuilt.read_file("body")?, body);
    rebuilt.fsck(true)?;
    Ok(())
}

#[test]
fn full_storage_maintenance_copies_live_ranges_from_a_sparse_pack() -> TestResult {
    use std::{
        io::{Read as _, Seek, SeekFrom, Write},
        sync::atomic::{AtomicU64, Ordering},
    };
    struct TestClock(AtomicU64);
    impl Clock for TestClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }
    let temp = tempfile::tempdir()?;
    let first = temp.path().join("first");
    let second = temp.path().join("second");
    std::fs::create_dir(&first)?;
    std::fs::create_dir(&second)?;
    let day = crate::core::index::retirement::DAY_MS;
    let clock = Arc::new(TestClock(AtomicU64::new(day)));
    let vault = Vault::create_with_clock(temp.path().join("vault"), "pw", clock.clone())?;
    vault.configure_full_storage(std::slice::from_ref(&first), 1)?;
    vault.write_file("history", b"old body eligible for retirement")?;
    let old = vault.head("history")?.version;
    let old_unit = vault.content_units("history")?[0];
    let kept = b"a complete version sharing this pack";
    vault.write_file("kept", kept)?;
    let kept_unit = vault.content_units("kept")?[0];
    let pack = vault.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
    assert!(
        pack.locator
            .units()
            .iter()
            .any(|(hash, _, _)| *hash == old_unit)
    );
    assert!(
        pack.locator
            .units()
            .iter()
            .any(|(hash, _, _)| *hash == kept_unit)
    );
    let name = pack.locator.pack.to_string();
    let (_, offset, length) = pack
        .locator
        .unit_ranges()
        .find(|(hash, _, _)| *hash == old_unit)
        .ok_or(Error::Aborted)?;
    let (offset, length) = (&offset, &length);
    let mark = |vault: &Vault| -> Result<()> {
        vault.flush_pending_records()?;
        let id = vault.device_id()?;
        let seq = vault
            .local_frontier()?
            .into_iter()
            .find(|position| position.device == id)
            .ok_or(Error::Aborted)?
            .seq;
        vault.mark_published(seq)
    };
    mark(&vault)?;
    clock.0.store(2 * day, Ordering::SeqCst);
    vault.write_file("history", b"the protected current body")?;
    vault.flush_remote_pack(true)?;
    mark(&vault)?;
    assert!(vault.purge_version(&old)?.is_some());
    clock.0.store(33 * day, Ordering::SeqCst);
    assert!(vault.unretired_units(&[old_unit])?.is_empty());
    {
        let mut damaged = std::fs::OpenOptions::new()
            .write(true)
            .open(first.join(&name))?;
        damaged.seek(SeekFrom::Start(*offset))?;
        damaged.write_all(&vec![0; *length as usize])?;
        damaged.sync_all()?;
    }
    vault.repair_full_storage()?;
    vault.add_full_storage_volume(&second)?;
    vault.drain_full_storage_volume(&first)?;
    {
        let mut repaired = std::fs::File::open(second.join(&name))?;
        assert_eq!(
            repaired.metadata()?.len(),
            pack.prepared.pack_id.length_bytes()
        );
        repaired.seek(SeekFrom::Start(*offset))?;
        let mut released = vec![1; *length as usize];
        repaired.read_exact(&mut released)?;
        assert!(released.into_iter().all(|byte| byte == 0));
    }

    assert_eq!(vault.read_file("kept")?, kept);
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn full_storage_releases_dead_ranges_and_removes_an_empty_pack() -> TestResult {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "pw")?;
    // Incompressible, so releasing it frees whole blocks.
    let mut dead = vec![0; 512 * 1024];
    blake3::Hasher::new()
        .update(b"dead-range")
        .finalize_xof()
        .fill(&mut dead);
    vault.write_file("dead-range", &dead)?;
    vault.write_file("neighbor", b"live range in the same pack")?;
    let neighbor = vault.content_units("neighbor")?[0];
    let mixed = vault.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
    vault.write_file("empty-after-release", b"sole range")?;
    let empty = vault.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
    vault.flush_full_storage()?;

    let mixed_path = root
        .path()
        .join("storage")
        .join(mixed.locator.pack.to_string());
    let empty_path = root
        .path()
        .join("storage")
        .join(empty.locator.pack.to_string());
    let before = crate::core::storage::durability::allocated_bytes(&mixed_path)?;
    {
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        for (hash, _, _) in &mixed.locator.units() {
            if hash != &neighbor {
                release_unit(&tx, hash, &|other| Ok(*other == neighbor))?;
            }
        }
        assert!(release_unit(&tx, &empty.locator.units()[0].0, &|_| Ok(false))? > 0);
    }
    assert!(crate::core::storage::durability::allocated_bytes(&mixed_path)? < before);
    assert_eq!(
        std::fs::metadata(mixed_path)?.len(),
        mixed.prepared.pack_id.length_bytes()
    );
    assert!(!empty_path.exists());
    assert_eq!(vault.read_file("neighbor")?, b"live range in the same pack");
    Ok(())
}
