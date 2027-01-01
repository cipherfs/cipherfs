//! Store acknowledgement must not re-decode a shared catalogue for every unit.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
use super::*;

use cipherfs::core::storage::CiphertextSource;
use std::sync::Arc;

struct Original([u8; 32], Vec<u8>);

impl CiphertextSource for Original {
    fn fetch_ciphertext(&self, hash: &[u8]) -> cipherfs::core::Result<Option<Vec<u8>>> {
        Ok((hash == self.0).then(|| self.1.clone()))
    }
}

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn removed_store_leaves_staged_packs_until_a_holder_confirms() -> TestResult {
    use cipherfs::core::storage::{StoreConfig, StoreLocation};

    let root = tempfile::tempdir()?;
    let vault_path = root.path().join("vault");
    let vault = Vault::create(&vault_path, "pw")?;
    vault.set_role(Role::Partial)?;
    let mut options = vault.write_options()?;
    options.publisher.publish_window_ms = 0;
    options.remote_packs.index_stub_quiet_ms = 0;
    vault.set_write_options(options)?;
    let pending =
        cipherfs::core::vault::PendingDevice::new("staging peer")?.with_role(Role::Partial);
    let enrollment = vault.enroll_device(&pending.request()?)?;
    let peer = pending.complete(
        root.path().join("peer"),
        "pw",
        &enrollment,
        Default::default(),
    )?;

    let removed = root.path().join("removed");
    std::fs::create_dir(&removed)?;
    let store = crate::sync::DirectoryObjectStore::open(&removed, Default::default())?;
    let removed_id = VaultSyncEngine::new(&vault, &store).store_id()?;
    vault.add_store(StoreConfig::new(
        removed_id,
        StoreLocation::Directory {
            path: removed,
            cloud_folder: false,
        },
    ))?;
    let payload = b"staged content must survive removal of its store configuration";
    vault.write_file("waiting", payload)?;
    let pack = vault
        .flush_remote_pack(true)?
        .ok_or("missing staged pack")?;
    let staged = vault.prepared_remote_pack_bytes(&pack)?;

    assert!(vault.remove_store(&removed_id)?);
    assert!(crate::sync::configured_background_stores(&vault)?.is_empty());
    assert_eq!(vault.pending_remote_packs(8)?, [pack.clone()]);
    assert_eq!(vault.prepared_remote_pack_bytes(&pack)?, staged);
    assert_eq!(vault.read_file("waiting")?, payload);
    vault.set_test_staging_capacity(vault.staged_bytes()?)?;
    assert!(matches!(
        vault.write_file("blocked", b"new bytes need space"),
        Err(cipherfs::core::Error::StorageFull)
    ));
    assert_eq!(vault.prepared_remote_pack_bytes(&pack)?, staged);

    let replacement = root.path().join("replacement");
    std::fs::create_dir(&replacement)?;
    let store = crate::sync::DirectoryObjectStore::open(&replacement, Default::default())?;
    let replacement_id = VaultSyncEngine::new(&vault, &store).store_id()?;
    vault.add_store(StoreConfig::new(
        replacement_id,
        StoreLocation::Directory {
            path: replacement,
            cloud_folder: false,
        },
    ))?;
    let targets = crate::sync::configured_background_stores(&vault)?;
    let [target] = targets.as_slice() else {
        return Err("expected only the replacement store".into());
    };
    let engine = VaultSyncEngine::new(&vault, target.store.as_ref());
    assert_eq!(engine.store_id()?, replacement_id);
    assert!(engine.synchronize()?.uploaded_packs > 0);
    engine.synchronize()?;
    assert!(vault.pending_remote_packs(8)?.is_empty());
    assert!(vault.store_has_pack(&replacement_id, &pack.locator.pack)?);
    assert!(!vault.store_has_pack(&removed_id, &pack.locator.pack)?);
    VaultSyncEngine::new(&peer, target.store.as_ref()).synchronize()?;
    crate::sync::register_store_content_source(&peer, target.store.clone())?;
    assert_eq!(peer.read_file("waiting")?, payload);

    // A retained store can have confirmed before removal. Its next ordinary
    // round must finish the existing transfer without uploading the pack twice.
    vault.set_test_staging_capacity(16 * 1024 * 1024)?;
    let unavailable = root.path().join("unavailable");
    std::fs::create_dir(&unavailable)?;
    let unavailable_store =
        crate::sync::DirectoryObjectStore::open(&unavailable, Default::default())?;
    let unavailable_id = VaultSyncEngine::new(&vault, &unavailable_store).store_id()?;
    vault.add_store(StoreConfig::new(
        unavailable_id,
        StoreLocation::Directory {
            path: unavailable,
            cloud_folder: false,
        },
    ))?;
    let next_payload = b"the remaining holder already confirmed these bytes";
    vault.write_file("already-confirmed", next_payload)?;
    let pack = vault
        .flush_remote_pack(true)?
        .ok_or("missing second staged pack")?;
    engine.synchronize()?;
    assert!(vault.store_has_pack(&replacement_id, &pack.locator.pack)?);
    assert_eq!(vault.pending_remote_packs(8)?, [pack.clone()]);
    assert!(vault.remove_store(&unavailable_id)?);
    assert_eq!(vault.pending_remote_packs(8)?, [pack]);
    assert_eq!(engine.synchronize()?.uploaded_packs, 0);
    assert!(vault.pending_remote_packs(8)?.is_empty());
    assert_eq!(vault.staged_bytes()?, 0);
    Ok(())
}

#[test]
fn revoked_device_preserves_staging_and_the_cutoff_pack_remains_readable() -> TestResult {
    let root = tempfile::tempdir()?;
    let owner = Vault::create(root.path().join("owner"), "pw")?;
    let pending =
        cipherfs::core::vault::PendingDevice::new("cutoff writer")?.with_role(Role::Partial);
    let enrollment = owner.enroll_device(&pending.request()?)?;
    let writer = pending.complete(
        root.path().join("writer"),
        "pw",
        &enrollment,
        Default::default(),
    )?;
    let writer_id = writer.device_id()?;
    let mut options = writer.write_options()?;
    options.publisher.publish_window_ms = 0;
    writer.set_write_options(options)?;

    let payload = b"body below the writer's revocation cutoff";
    writer.write_file("cutoff", payload)?;
    let pack = writer
        .flush_remote_pack(true)?
        .ok_or("missing staged pack")?;
    let ciphertext = writer.prepared_remote_pack_bytes(&pack)?;
    writer.publish_pack_slot(pack.prepared, vec![pack.locator.clone()])?;
    writer.flush_pending_records()?;
    for (_, segment) in writer.export_segments_since(&[])? {
        owner.import_segment(&segment)?;
    }
    assert_eq!(
        owner.content_units("cutoff")?,
        writer.content_units("cutoff")?
    );
    assert!(
        owner
            .pack_slot_publication(pack.prepared.pack_id)?
            .is_some()
    );
    owner.revoke_device(writer_id)?;
    for (_, segment) in owner.export_segments_since(&[])? {
        writer.import_segment(&segment)?;
    }
    assert!(!writer.is_member(&writer_id)?);

    let path = root.path().join("store");
    std::fs::create_dir(&path)?;
    let store = Arc::new(crate::sync::DirectoryObjectStore::open(
        path,
        Default::default(),
    )?);
    let engine = VaultSyncEngine::new(&owner, store.as_ref());
    let store_id = engine.store_id()?;
    engine.synchronize()?;
    assert!(!owner.store_has_pack(&store_id, &pack.locator.pack)?);
    assert!(matches!(
        owner.read_file("cutoff"),
        Err(cipherfs::core::Error::ContentUnavailable)
    ));

    let report = VaultSyncEngine::new(&writer, store.as_ref()).synchronize()?;
    assert_eq!(report.uploaded_packs, 0);
    assert_eq!(writer.prepared_remote_pack_bytes(&pack)?, ciphertext);

    // The directory store permits any actor holding its write capability to
    // deliver ciphertext. The authenticated cutoff locator verifies its body.
    store.put(&pack.locator.pack, &mut ciphertext.as_slice())?;
    writer.mark_store_packs(&store_id, &[pack.locator.pack])?;
    assert!(matches!(
        writer.complete_remote_pack_upload(&pack, &store_id),
        Err(cipherfs::core::Error::PermissionDenied(_))
    ));
    assert_eq!(writer.prepared_remote_pack_bytes(&pack)?, ciphertext);
    crate::sync::register_store_content_source(&owner, store)?;
    assert_eq!(owner.read_file("cutoff")?, payload);
    Ok(())
}

#[test]
fn missing_staged_pack_is_restored() -> TestResult {
    restore_staged_pack(false, false, false)
}

#[test]
fn corrupted_staged_pack_is_restored() -> TestResult {
    restore_staged_pack(false, true, false)
}

#[test]
fn missing_published_staged_pack_is_restored() -> TestResult {
    restore_staged_pack(true, false, false)
}

#[test]
fn truncated_published_staged_pack_is_restored() -> TestResult {
    restore_staged_pack(true, false, true)
}

#[test]
fn missing_unpublished_staged_pack_is_replaced() -> TestResult {
    replace_unpublished_staged_pack(false)
}

#[test]
fn truncated_unpublished_staged_pack_is_replaced() -> TestResult {
    replace_unpublished_staged_pack(true)
}

fn replace_unpublished_staged_pack(truncate: bool) -> TestResult {
    let root = tempfile::tempdir()?;
    let vault_path = root.path().join("vault");
    let vault = Vault::create(&vault_path, "pw")?;
    vault.set_role(Role::Partial)?;
    let mut options = vault.write_options()?;
    options.publisher.publish_window_ms = 0;
    vault.set_write_options(options)?;
    let source_path = root.path().join("source");
    let target_path = root.path().join("target");
    std::fs::create_dir(&source_path)?;
    std::fs::create_dir(&target_path)?;
    let source = crate::sync::DirectoryObjectStore::open(source_path, Default::default())?;
    let target = crate::sync::DirectoryObjectStore::open(target_path, Default::default())?;

    let body = b"verified bytes for an unpublished repair pack";
    vault.write_file("current", body)?;
    let hash = vault.content_units("current")?[0];
    let original = vault
        .get_cached_ciphertext(&hash)?
        .ok_or("missing original")?;
    VaultSyncEngine::new(&vault, &source).synchronize()?;
    assert!(vault.pending_remote_packs(8)?.is_empty());
    vault.set_content_source(Arc::new(Original(hash, original.clone())))?;

    assert!(vault.append_remote_pack_unit(hash, &original)?.is_empty());
    let damaged = vault.flush_repair_pack()?.ok_or("missing repair pack")?;
    let old = damaged.prepared.pack_id;
    assert!(vault.pack_slot_publication(old)?.is_none());
    let file = vault_path
        .join("staging")
        .join(format!("{:016x}.pack", old.slot()));
    if truncate {
        std::fs::OpenOptions::new()
            .write(true)
            .open(file)?
            .set_len(1)?;
    } else {
        std::fs::remove_file(file)?;
    }

    let engine = VaultSyncEngine::new(&vault, &target);
    assert!(engine.synchronize()?.uploaded_packs > 0);
    assert!(vault.pending_remote_packs(8)?.is_empty());
    assert!(vault.pack_slot_publication(old)?.is_none());
    assert!(matches!(
        target.get(&damaged.locator.pack)?,
        Fetch::NotArrived
    ));
    assert_eq!(vault.read_file("current")?, body);
    Ok(())
}

#[test]
fn missing_published_preparation_is_completed_from_verified_store_object() -> TestResult {
    recover_published_preparation(true, false)
}

#[test]
fn missing_published_preparation_and_store_object_are_rebuilt() -> TestResult {
    recover_published_preparation(false, false)
}

#[test]
fn truncated_published_preparation_is_completed_from_verified_store_object() -> TestResult {
    recover_published_preparation(true, true)
}

#[test]
fn truncated_published_preparation_is_rebuilt_from_verified_units() -> TestResult {
    recover_published_preparation(false, true)
}

#[test]
fn missing_published_preparation_and_original_hold_content_position() -> TestResult {
    let root = tempfile::tempdir()?;
    let vault_path = root.path().join("vault");
    let vault = Vault::create(&vault_path, "pw")?;
    vault.set_role(Role::Partial)?;
    let mut options = vault.write_options()?;
    options.publisher.publish_window_ms = 0;
    options.remote_packs.index_stub_quiet_ms = 0;
    vault.set_write_options(options)?;
    std::fs::create_dir(root.path().join("store"))?;
    let store =
        crate::sync::DirectoryObjectStore::open(root.path().join("store"), Default::default())?;
    let engine = VaultSyncEngine::new(&vault, &store);
    engine.synchronize()?;
    let store_id = engine.store_id()?;
    let owner = vault.device_id()?;

    let mut state = 7u64;
    let body = (0..128 * 1024)
        .map(|_| {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            (state >> 56) as u8
        })
        .collect::<Vec<_>>();
    vault.write_file("pending", &body)?;
    vault.flush_pending_records()?;
    let version_seq = vault
        .local_frontier()?
        .into_iter()
        .find(|tip| tip.device == owner)
        .ok_or("missing version segment")?
        .seq;
    let hashes = vault.content_units("pending")?;
    assert_eq!(hashes.len(), 1);
    let hash = hashes[0];
    let bytes = vault
        .get_cached_ciphertext(&hash)?
        .ok_or("missing original")?;
    let pack = vault
        .flush_remote_pack(true)?
        .ok_or("missing preparation")?;
    vault.publish_pack_slot(pack.prepared, vec![pack.locator.clone()])?;
    assert!(
        vault
            .pack_slot_publication(pack.prepared.pack_id)?
            .is_some()
    );
    std::fs::remove_file(
        vault_path
            .join("staging")
            .join(format!("{:016x}.pack", pack.prepared.pack_id.slot())),
    )?;
    assert!(vault.get_cached_ciphertext(&hash)?.is_none());

    let report = engine.synchronize()?;
    assert_eq!(
        report.lost_pack_preparations,
        [LostPackPreparation {
            pack: pack.locator.pack,
            missing_units_count: 1
        }]
    );
    // Progress names the fixed reason and the source position, never the
    // unit: a unit is named by its plaintext (format C6).
    let blocker = report
        .content_blocker
        .clone()
        .ok_or("missing content blocker")?;
    assert_eq!(blocker.device, owner.to_string());
    assert!(blocker.segment_sequence > 0 && blocker.segment_sequence <= version_seq);
    assert!(!blocker.reason.is_empty());
    let shown = serde_json::to_value(&blocker)?;
    let mut fields: Vec<_> = shown
        .as_object()
        .ok_or("blocker is not an object")?
        .keys()
        .cloned()
        .collect();
    fields.sort();
    assert_eq!(
        fields,
        ["device", "metadata_deficit", "reason", "segment_sequence"]
    );
    let text = shown.to_string();
    // The id text of the unit's 32 bytes, as any public identity spells it.
    let id_text = cipherfs::core::DeviceId(hash).to_string();
    let id_text = id_text.trim_start_matches("ed25519-").to_owned();
    for spelling in [hex::encode(hash), id_text] {
        assert!(!text.contains(&spelling), "{text}");
    }
    assert!(vault.pending_remote_packs(8)?.is_empty());
    assert!(
        report
            .store_content_frontier
            .get(&owner)
            .copied()
            .unwrap_or(0)
            < version_seq
    );
    assert!(!vault.store_has_pack(&store_id, &pack.locator.pack)?);
    vault.close()?;
    let vault = Vault::open(&vault_path, "pw")?;
    vault.set_content_source(Arc::new(Original(hash, bytes)))?;
    let engine = VaultSyncEngine::new(&vault, &store).with_publication_barrier(true);
    let report = engine.synchronize()?;
    assert!(report.uploaded_packs > 0);
    assert!(
        report
            .store_content_frontier
            .get(&owner)
            .copied()
            .unwrap_or(0)
            >= version_seq,
        "{:?}",
        report.content_blocker
    );
    assert_eq!(vault.read_file("pending")?, body);
    Ok(())
}

fn recover_published_preparation(store_has_original: bool, truncate: bool) -> TestResult {
    let root = tempfile::tempdir()?;
    let vault_path = root.path().join("vault");
    let vault = Vault::create(&vault_path, "pw")?;
    vault.set_role(Role::Partial)?;
    let mut options = vault.write_options()?;
    options.publisher.publish_window_ms = 0;
    vault.set_write_options(options)?;
    std::fs::create_dir(root.path().join("store"))?;
    let store =
        crate::sync::DirectoryObjectStore::open(root.path().join("store"), Default::default())?;
    let engine = VaultSyncEngine::new(&vault, &store);
    engine.synchronize()?;
    vault.write_file("pending", b"published pack awaiting confirmation")?;
    let hash = vault.content_units("pending")?[0];
    let pack = vault
        .flush_remote_pack(true)?
        .ok_or("missing preparation")?;
    let frozen = vault.prepared_remote_pack_bytes(&pack)?;
    vault.publish_pack_slot(pack.prepared, vec![pack.locator.clone()])?;
    assert!(
        vault
            .pack_slot_publication(pack.prepared.pack_id)?
            .is_some()
    );
    if store_has_original {
        store.put(&pack.locator.pack, &mut frozen.as_slice())?;
    } else {
        vault.set_content_source(Arc::new(Original(hash, frozen)))?;
    }
    let spool = vault_path
        .join("staging")
        .join(format!("{:016x}.pack", pack.prepared.pack_id.slot()));
    if truncate {
        std::fs::OpenOptions::new()
            .write(true)
            .open(spool)?
            .set_len(1)?;
    } else {
        std::fs::remove_file(spool)?;
    }
    let report = engine.synchronize()?;
    assert!(vault.pending_remote_packs(8)?.is_empty());
    if !store_has_original {
        assert!(report.uploaded_packs > 0);
    }
    assert!(vault.store_has_pack(&engine.store_id()?, &pack.locator.pack)?);
    assert!(
        vault
            .pack_locator_index()?
            .locate(&hash)?
            .iter()
            .any(|location| location.pack == pack.locator.pack)
    );
    assert!(
        vault
            .pack_slot_publication(pack.prepared.pack_id)?
            .is_some()
    );
    Ok(())
}

fn restore_staged_pack(published: bool, corrupt: bool, truncate: bool) -> TestResult {
    let root = tempfile::tempdir()?;
    let vault_path = root.path().join("vault");
    let vault = Vault::create(&vault_path, "pw")?;
    vault.set_role(Role::Partial)?;
    let mut options = vault.write_options()?;
    options.publisher.publish_window_ms = 0;
    options.remote_packs.index_stub_quiet_ms = 0;
    vault.set_write_options(options)?;
    let peer = cipherfs::core::vault::PendingDevice::new("recovery peer")?.with_role(Role::Partial);
    let enrollment = vault.enroll_device(&peer.request()?)?;
    let peer = peer.complete(
        root.path().join("peer"),
        "pw",
        &enrollment,
        Default::default(),
    )?;
    vault.write_file("pending", b"content whose prepared upload is missing")?;
    let hash = vault.content_units("pending")?[0];
    let ciphertext = vault
        .get_cached_ciphertext(&hash)?
        .ok_or("missing local ciphertext")?;
    let pack = vault
        .flush_remote_pack(true)?
        .ok_or("missing prepared pack")?;
    let path = vault_path
        .join("staging")
        .join(format!("{:016x}.pack", pack.prepared.pack_id.slot()));
    if published {
        vault.publish_pack_slot(pack.prepared, vec![pack.locator.clone()])?;
        vault.flush_pending_records()?;
        assert!(
            vault
                .pack_slot_publication(pack.prepared.pack_id)?
                .is_some()
        );
    }
    if truncate {
        let length = std::fs::metadata(&path)?.len();
        assert!(length > 1);
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)?
            .set_len(length / 2)?;
    } else if corrupt {
        std::fs::write(path, vec![0; ciphertext.len()])?;
    } else {
        std::fs::remove_file(path)?;
    }
    vault.set_content_source(Arc::new(Original(hash, ciphertext)))?;
    std::fs::create_dir(root.path().join("store"))?;
    let store = std::sync::Arc::new(crate::sync::DirectoryObjectStore::open(
        root.path().join("store"),
        Default::default(),
    )?);
    let engine = VaultSyncEngine::new(&vault, store.as_ref());
    let report = engine.synchronize()?;
    assert!(report.uploaded_packs > 0);
    assert!(vault.pending_remote_packs(8)?.is_empty());
    assert!(
        vault
            .pack_slot_publication(pack.prepared.pack_id)?
            .is_some()
    );
    assert_eq!(
        vault.read_file("pending")?,
        b"content whose prepared upload is missing"
    );
    engine.synchronize()?;
    VaultSyncEngine::new(&peer, store.as_ref()).synchronize()?;
    assert!(
        !vault.pack_locator_index()?.locate(&hash)?.is_empty(),
        "owner lacks rebuilt locator"
    );
    assert!(
        !peer.pack_locator_index()?.locate(&hash)?.is_empty(),
        "peer lacks rebuilt locator"
    );
    crate::sync::register_store_content_source(&peer, store)?;
    assert_eq!(
        peer.read_file("pending")?,
        b"content whose prepared upload is missing"
    );
    Ok(())
}

fn fragmented_empty_owner(root: &std::path::Path) -> cipherfs::core::Result<Vault> {
    let vault = Vault::create(root, "pw")?;
    let mut options = vault.write_options()?;
    options.publisher.publish_window_ms = 0;
    vault.set_write_options(options)?;
    for index in 0..3 * SYNC_CONTENT_SEGMENT_MAX_COUNT {
        vault.write_file(&format!("empty/{index}"), b"")?;
    }
    assert!(
        vault
            .local_frontier()?
            .iter()
            .any(|entry| entry.seq > 2 * SYNC_CONTENT_SEGMENT_MAX_COUNT as u64)
    );
    Ok(vault)
}

#[test]
fn explicit_content_exchange_crosses_empty_segment_pages_before_live_body() -> TestResult {
    let root = tempfile::tempdir()?;
    let a = fragmented_empty_owner(&root.path().join("a"))?;
    let pending = cipherfs::core::vault::PendingDevice::new("cold peer")?.with_role(Role::Partial);
    let bundle = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &bundle, Default::default())?;
    a.write_file("live-body", b"body after three empty pages")?;
    std::fs::create_dir(root.path().join("store"))?;
    let store = std::sync::Arc::new(crate::sync::DirectoryObjectStore::open(
        root.path().join("store"),
        Default::default(),
    )?);
    super::configure_any_test_store(&a, store.as_ref(), false)?;
    let report = VaultSyncEngine::new(&a, store.as_ref()).synchronize()?;
    assert_eq!(report.waiting_for_content_segments, 0);
    assert!(report.uploaded_packs > 0);
    let id = VaultSyncEngine::new(&a, store.as_ref()).store_id()?;
    assert_eq!(a.store_content_marks(&id)?, a.store_marks(&id)?);
    super::configure_any_test_store(&b, store.as_ref(), false)?;
    VaultSyncEngine::new(&b, store.as_ref()).synchronize()?;
    crate::sync::register_store_content_source(&b, store)?;
    assert_eq!(b.read_file("live-body")?, b"body after three empty pages");
    Ok(())
}

#[test]
fn bounded_background_content_exchange_reports_unvisited_empty_pages() -> TestResult {
    let root = tempfile::tempdir()?;
    let a = fragmented_empty_owner(&root.path().join("a"))?;
    std::fs::create_dir(root.path().join("store"))?;
    let store =
        crate::sync::DirectoryObjectStore::open(root.path().join("store"), Default::default())?;
    let engine = VaultSyncEngine::new(&a, &store).with_remote_pack_barrier(false);
    let id = engine.store_id()?;
    let metadata = a
        .local_frontier()?
        .into_iter()
        .map(|entry| (entry.device, entry.seq))
        .collect::<BTreeMap<_, _>>();
    // Offer every actual index segment first, so this case measures the
    // bounded content page independently of the index-offer page budget.
    let mut setup = SyncReport::default();
    for _ in 0..MAX_ROUND_PASSES {
        engine.push_metadata(&id, &a.store_marks(&id)?, &BTreeMap::new(), &mut setup)?;
        if a.store_marks(&id)? == metadata {
            break;
        }
    }
    assert_eq!(a.store_marks(&id)?, metadata);
    assert!(a.store_content_marks(&id)?.is_empty());
    let report = engine.synchronize()?;
    assert!(report.waiting_for_content_segments > 0);
    assert_ne!(a.store_content_marks(&id)?, a.store_marks(&id)?);
    Ok(())
}

#[test]
fn content_confirmation_bounds_shared_catalogue_source_reads() -> TestResult {
    const NAME: &str = "sync::engine::content_confirmation_tests::content_confirmation_bounds_shared_catalogue_source_reads";
    if std::env::var("CIPHERFS_CONTENT_CONFIRMATION_CHILD").as_deref() != Ok(NAME) {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env("CIPHERFS_CONTENT_CONFIRMATION_CHILD", NAME)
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
    let a = Vault::create(root.path().join("a"), "pw")?;
    let pending =
        cipherfs::core::vault::PendingDevice::new("cold partial")?.with_role(Role::Partial);
    let bundle = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &bundle, Default::default())?;
    for index in 0..512u32 {
        a.put_object(&index.to_be_bytes(), &index.to_be_bytes())?;
    }
    a.flush_pending_records()?;
    let mut options = a.write_options()?;
    options.publisher.publish_window_ms = 0;
    a.set_write_options(options)?;
    std::fs::create_dir(root.path().join("store"))?;
    let store =
        crate::sync::DirectoryObjectStore::open(root.path().join("store"), Default::default())?;
    super::configure_any_test_store(&a, &store, false)?;
    VaultSyncEngine::new(&a, &store)
        .with_checkpoint_bootstrap(false)
        .synchronize()?;
    let mut pending = a.export_segments_since(&[])?;
    while !pending.is_empty() {
        let before = pending.len();
        let mut deferred = Vec::new();
        for (name, bytes) in pending {
            if matches!(b.import_segment(&bytes)?, ImportOutcome::Deferred { .. }) {
                deferred.push((name, bytes));
            }
        }
        assert!(deferred.len() < before);
        pending = deferred;
    }
    super::configure_any_test_store(&b, &store, false)?;
    let engine = VaultSyncEngine::new(&b, &store).with_checkpoint_bootstrap(false);
    let id = engine.identify()?;
    // These exact original positions have already been PUT by A. Only content
    // confirmation is measured; no network or local receipt is invented here.
    let metadata = a
        .local_frontier()?
        .into_iter()
        .map(|p| (p.device, p.seq))
        .collect::<BTreeMap<_, _>>();
    b.set_store_marks(&id, &metadata)?;
    let measurement = cipherfs::core::work_metrics::WorkMeasurement::begin_thread()?;
    let mut report = SyncReport::default();
    engine.advance_store_content(&id, None, &mut report)?;
    let work = measurement.finish();
    println!("{}", serde_json::to_string(&work)?);
    assert_eq!(report.waiting_for_content_segments, 0);
    assert_eq!(b.store_content_marks(&id)?, metadata);
    assert!(
        work.metadata_value_read_bytes <= 8 * 1024 * 1024,
        "{work:?}"
    );
    Ok(())
}

#[test]
fn cloud_bulk_offers_amortize_confirmation_without_acknowledging_pending_uploads() -> TestResult {
    struct Provider {
        inner: crate::sync::DirectoryObjectStore,
        ready: std::sync::atomic::AtomicBool,
    }
    impl crate::sync::ObjectStore for Provider {
        fn limits(&self) -> crate::sync::ObjectStoreLimits {
            self.inner.limits()
        }
        fn requires_upload_confirmation(&self) -> bool {
            true
        }
        fn upload_state(
            &self,
            _: crate::sync::UploadTarget<'_>,
        ) -> crate::sync::ObjectStoreResult<crate::sync::UploadState> {
            Ok(if self.ready.load(std::sync::atomic::Ordering::Acquire) {
                crate::sync::UploadState::Uploaded
            } else {
                crate::sync::UploadState::Uploading
            })
        }
        fn put(
            &self,
            n: &ObjectName,
            p: &mut dyn std::io::Read,
        ) -> crate::sync::ObjectStoreResult<PutResult> {
            self.inner.put(n, p)
        }
        fn get(&self, n: &ObjectName) -> crate::sync::ObjectStoreResult<Fetch> {
            self.inner.get(n)
        }
        fn list(
            &self,
            p: &str,
            a: Option<&str>,
            l: usize,
        ) -> crate::sync::ObjectStoreResult<crate::sync::ObjectPage> {
            self.inner.list(p, a, l)
        }
        fn delete(&self, n: &ObjectName) -> crate::sync::ObjectStoreResult<()> {
            self.inner.delete(n)
        }
        fn read_descriptor(&self) -> crate::sync::ObjectStoreResult<Option<Vec<u8>>> {
            self.inner.read_descriptor()
        }
        fn create_descriptor(&self, b: &[u8]) -> crate::sync::ObjectStoreResult<PutResult> {
            self.inner.create_descriptor(b)
        }
    }
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("vault"), "test-only")?;
    // These cases isolate provider confirmation after an explicit publication wait.
    let mut options = vault.write_options()?;
    options.publisher.publish_window_ms = 0;
    vault.set_write_options(options)?;
    let mut body = vec![0u8; 24 * 1024 * 1024];
    let mut state = 7u64;
    for chunk in body.chunks_exact_mut(8) {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        chunk.copy_from_slice(&state.to_le_bytes());
    }
    vault.write_file("bulk", &body)?;
    // Provider receipts are checked only after an explicit publication boundary.
    vault.flush_pending_records()?;
    std::fs::create_dir(root.path().join("store"))?;
    let store = Provider {
        inner: crate::sync::DirectoryObjectStore::open(
            root.path().join("store"),
            Default::default(),
        )?,
        ready: std::sync::atomic::AtomicBool::new(false),
    };
    super::configure_any_test_store(&vault, &store, false)?;
    let engine = VaultSyncEngine::new(&vault, &store).with_remote_pack_barrier(false);
    let report = engine.synchronize()?;
    assert!(
        report.uploaded_size_bytes >= 16 * 1024 * 1024,
        "cloud offer batch was too small: {report:?}"
    );
    let id = engine.store_id()?;
    assert!(vault.store_content_marks(&id)?.is_empty());
    assert!(!vault.only_local_versions()?.is_empty());
    store
        .ready
        .store(true, std::sync::atomic::Ordering::Release);
    VaultSyncEngine::new(&vault, &store)
        .with_publication_barrier(true)
        .synchronize()?;
    assert!(vault.only_local_versions()?.is_empty());
    assert!(!vault.store_content_marks(&id)?.is_empty());
    Ok(())
}

#[test]
fn cloud_confirmation_checks_only_exact_dependencies_and_preserves_recovery() -> TestResult {
    use std::sync::atomic::{AtomicBool, Ordering};
    struct Provider {
        inner: crate::sync::DirectoryObjectStore,
        root: std::path::PathBuf,
        identity: AtomicBool,
        index: AtomicBool,
        content: AtomicBool,
        recovery: AtomicBool,
        unrelated: ObjectName,
    }
    impl crate::sync::ObjectStore for Provider {
        fn limits(&self) -> crate::sync::ObjectStoreLimits {
            self.inner.limits()
        }
        fn requires_upload_confirmation(&self) -> bool {
            true
        }
        fn upload_state(
            &self,
            target: crate::sync::UploadTarget<'_>,
        ) -> crate::sync::ObjectStoreResult<crate::sync::UploadState> {
            let (exists, ready) = match target {
                crate::sync::UploadTarget::Descriptor => (
                    self.root.join(crate::sync::STORE_DESCRIPTOR_NAME).is_file(),
                    self.identity.load(Ordering::Acquire),
                ),
                crate::sync::UploadTarget::Object(name) => {
                    let ready = match name {
                        ObjectName::FormatNotice { .. } | ObjectName::Store(_) => {
                            self.identity.load(Ordering::Acquire)
                        }
                        ObjectName::Segment { .. } | ObjectName::SegmentContainer { .. } => {
                            self.index.load(Ordering::Acquire)
                        }
                        ObjectName::Recovery { .. } => self.recovery.load(Ordering::Acquire),
                        ObjectName::Pack { .. } => {
                            *name != self.unrelated && self.content.load(Ordering::Acquire)
                        }
                        _ => false,
                    };
                    (self.root.join(name.to_string()).is_file(), ready)
                }
            };
            Ok(if !exists {
                crate::sync::UploadState::Unknown
            } else if ready {
                crate::sync::UploadState::Uploaded
            } else {
                crate::sync::UploadState::Uploading
            })
        }
        fn put(
            &self,
            n: &ObjectName,
            p: &mut dyn std::io::Read,
        ) -> crate::sync::ObjectStoreResult<PutResult> {
            self.inner.put(n, p)
        }
        fn get(&self, n: &ObjectName) -> crate::sync::ObjectStoreResult<Fetch> {
            self.inner.get(n)
        }
        fn list(
            &self,
            p: &str,
            a: Option<&str>,
            l: usize,
        ) -> crate::sync::ObjectStoreResult<crate::sync::ObjectPage> {
            self.inner.list(p, a, l)
        }
        fn delete(&self, n: &ObjectName) -> crate::sync::ObjectStoreResult<()> {
            self.inner.delete(n)
        }
        fn read_descriptor(&self) -> crate::sync::ObjectStoreResult<Option<Vec<u8>>> {
            self.inner.read_descriptor()
        }
        fn create_descriptor(&self, b: &[u8]) -> crate::sync::ObjectStoreResult<PutResult> {
            self.inner.create_descriptor(b)
        }
    }
    let root = tempfile::tempdir()?;
    let (vault, _recovery) =
        Vault::create_with_recovery_key(root.path().join("vault"), "test-only")?;
    let mut options = vault.write_options()?;
    options.publisher.publish_window_ms = 0;
    vault.set_write_options(options)?;
    vault.write_file("original", b"dependency proof fixture")?;
    // Provider receipts are checked only after an explicit publication boundary.
    vault.flush_pending_records()?;
    let store_root = root.path().join("store");
    std::fs::create_dir(&store_root)?;
    let unrelated = ObjectName::pack(DeviceId([77; 32]), 1, b"unrelated")?;
    let store = Provider {
        inner: crate::sync::DirectoryObjectStore::open(&store_root, Default::default())?,
        root: store_root,
        identity: AtomicBool::new(false),
        index: AtomicBool::new(false),
        content: AtomicBool::new(false),
        recovery: AtomicBool::new(false),
        unrelated,
    };
    super::configure_any_test_store(&vault, &store, false)?;
    let engine = VaultSyncEngine::new(&vault, &store).with_publication_barrier(true);
    engine.synchronize()?;
    let id = engine.store_id()?;
    assert!(vault.store_marks(&id)?.is_empty());
    assert!(vault.store_content_marks(&id)?.is_empty());
    store.inner.put(&unrelated, &mut b"unrelated".as_slice())?;
    store.identity.store(true, Ordering::Release);
    store.index.store(true, Ordering::Release);
    engine.synchronize()?;
    assert!(
        !vault.store_marks(&id)?.is_empty(),
        "unrelated content upload blocked exact index offers"
    );
    assert!(
        vault.store_content_marks(&id)?.is_empty(),
        "pending content was acknowledged"
    );
    store.content.store(true, Ordering::Release);
    engine.synchronize()?;
    assert!(
        vault.store_content_marks(&id)?.is_empty(),
        "configured recovery must be uploaded before content acknowledgment"
    );
    store.recovery.store(true, Ordering::Release);
    store.index.store(false, Ordering::Release);
    let offered = vault.store_marks(&id)?;
    vault.write_file("latest", b"new metadata must be confirmed too")?;
    // Provider receipts are checked only after an explicit publication boundary.
    vault.flush_pending_records()?;
    engine.synchronize()?;
    assert_eq!(
        vault.store_marks(&id)?,
        offered,
        "unconfirmed index advanced its prefix"
    );
    assert!(!vault.only_local_versions()?.is_empty());
    store.index.store(true, Ordering::Release);
    engine.synchronize()?;
    assert!(
        vault.only_local_versions()?.is_empty(),
        "unrelated upload blocked an otherwise complete content prefix"
    );
    assert!(
        !crate::sync::cloud_folder::uploads_confirmed(&store)?,
        "fixture must retain its unrelated pending object"
    );
    assert_eq!(
        vault.read_file("latest")?,
        b"new metadata must be confirmed too"
    );
    Ok(())
}

#[test]
fn partial_eviction_waits_for_store_confirmation_after_local_pack_publication() -> TestResult {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("owner"), "test-only")?;
    vault.set_role(Role::Partial)?;
    let mut policy = vault.local_content_policy()?;
    policy.read_cache_max_bytes = 0;
    vault.set_local_content_policy(&policy)?;
    vault.write_file("pending", &vec![7; 64 * 1024])?;
    let pack = vault
        .flush_remote_pack(true)?
        .ok_or("missing staged pack")?;
    assert!(
        vault
            .pack_slot_publication(pack.prepared.pack_id)?
            .is_some()
    );
    assert!(!vault.only_local_versions()?.is_empty());
    assert_eq!(vault.evict_read_cache()?.evicted_units, 0);

    std::fs::create_dir(root.path().join("store"))?;
    let store =
        crate::sync::DirectoryObjectStore::open(root.path().join("store"), Default::default())?;
    let engine = VaultSyncEngine::new(&vault, &store).with_publication_barrier(true);
    let report = engine.synchronize()?;
    assert_eq!(report.content_confirmation.fully_confirmed_pack_count, 1);
    assert_eq!(
        engine.pack_confirmations(&[pack.locator.pack])?,
        vec![PackConfirmation {
            pack: pack.locator.pack,
            content_confirmed: true,
            fully_confirmed: true,
        }]
    );
    assert!(vault.only_local_versions()?.is_empty());
    assert!(vault.evict_read_cache()?.evicted_units > 0);
    Ok(())
}
