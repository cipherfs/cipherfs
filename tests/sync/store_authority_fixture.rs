//! Actual signed original chains for independent core-only authority regressions.
#[path = "support/configured_store.rs"]
mod configured_store;
use configured_store::configure_test_store;

use cipherfs::core::{
    LogicalArtifactLimits, Vault, VaultPolicy, vault::ExportOptions, vault::PendingDevice,
};
use cipherfs::sync::{
    DirectoryObjectStore, ObjectStore, ObjectStoreLimits, VaultSyncEngine,
    register_store_content_source,
};
use prost::Message;
use std::{path::Path, sync::Arc};

struct FixtureClock(std::sync::atomic::AtomicU64);

impl cipherfs::core::vault::Clock for FixtureClock {
    fn now_ms(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sync(vault: &Vault, store: &DirectoryObjectStore) -> TestResult {
    // A recovery fixture needs a complete, independently readable store snapshot.
    for _ in 0..8 {
        vault.flush_pending_records()?;
        configure_test_store(&vault, store, false)?;
        VaultSyncEngine::new(vault, store).synchronize()?;
        if vault.pending_record_count()? == 0 {
            return Ok(());
        }
    }
    Err("Fixture publication did not settle".into())
}

fn enroll(sponsor: &Vault, path: &Path, name: &str) -> Result<Vault, cipherfs::core::Error> {
    let pending = PendingDevice::new(name)?;
    let bundle = sponsor.enroll_device(&pending.request()?)?;
    pending.complete(path, "pw", &bundle, LogicalArtifactLimits::default())
}

fn copy_closed_vault(from: &Path, to: &Path) -> TestResult {
    std::fs::create_dir(to)?;
    std::fs::set_permissions(to, std::fs::metadata(from)?.permissions())?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        if entry.file_name() == ".cipherfs-owner" {
            continue;
        }
        if entry.file_type()?.is_dir() {
            copy_closed_vault(&entry.path(), &to.join(entry.file_name()))?;
        } else {
            std::fs::copy(entry.path(), to.join(entry.file_name()))?;
        }
    }
    Ok(())
}

fn write_recovery_inputs(
    root: &Path,
    a: &Vault,
    recovery: &cipherfs::core::RecoveryKey,
) -> TestResult {
    std::fs::write(
        root.join("recovery-key.txt"),
        format!("{}\n", recovery.to_text().expose_secret()),
    )?;
    std::fs::write(
        root.join("init-info.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "format": "cipherfs-init-info", "version": 1, "trust_anchor": a.init_info()?.trust_anchor, "stores": [],
        }))?,
    )?;
    Ok(())
}

#[test]
fn store_recovery_voids_looping_recovery_admission_and_can_join_again() -> TestResult {
    use cipherfs::core::index::{ObjectName, container};
    use cipherfs::core::storage::{StoreConfig, StoreLocation};
    use std::collections::BTreeMap;
    use std::sync::atomic::Ordering;
    use std::time::{SystemTime, UNIX_EPOCH};

    let temporary = tempfile::tempdir()?;
    let root = std::env::var_os("CIPHERFS_STORE_AUTHORITY_FIXTURE_PATH")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| temporary.path().to_path_buf())
        .join("authority-cycle-store");
    let store_path = root.join("store");
    std::fs::create_dir_all(&store_path)?;
    let store = DirectoryObjectStore::open(&store_path, ObjectStoreLimits::default())?;
    let (a, recovery) = Vault::create_with_recovery_key(root.join("a"), "pw")?;
    let g = enroll(&a, &root.join("g"), "G")?;
    let h = enroll(&a, &root.join("h"), "H")?;
    let r = Vault::join_with_recovery_key(
        root.join("r"),
        "pw",
        "R",
        &a.init_info()?,
        &recovery,
        &a.recovery_join_objects(LogicalArtifactLimits::default())?,
        LogicalArtifactLimits::default(),
    )?;
    let exchange = |vault: &Vault| -> TestResult {
        configure_test_store(vault, &store, false)?;
        for _ in 0..8 {
            vault.flush_pending_records()?;
            VaultSyncEngine::new(vault, &store)
                .with_maintenance_options(cipherfs::sync::StoreMaintenanceOptions {
                    checkpoint_publication_enabled: false,
                    checkpoint_bootstrap_enabled: false,
                    ..Default::default()
                })
                .synchronize()?;
            if vault.pending_record_count()? == 0 {
                return Ok(());
            }
        }
        Err("Cycle fixture publication did not settle".into())
    };
    for vault in [&a, &g, &h, &a, &g, &h] {
        exchange(vault)?;
    }
    for vault in [&r, &a, &r, &a] {
        exchange(vault)?;
    }
    a.ratify_recovery_devices()?;
    for vault in [&a, &r, &a, &r] {
        exchange(vault)?;
    }
    let h_id = h.device_id()?;
    let h_base_seq = h
        .local_frontier()?
        .into_iter()
        .find(|tip| tip.device == h_id)
        .map_or(0, |tip| tip.seq);
    let now = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
    let clock = Arc::new(FixtureClock(std::sync::atomic::AtomicU64::new(now)));
    for vault in [&r, &g, &h] {
        vault.set_clock(clock.clone())?;
    }
    r.revoke_device(g.device_id()?)?;
    clock.0.fetch_add(10, Ordering::SeqCst);
    g.revoke_device(h.device_id()?)?;
    clock.0.fetch_add(10, Ordering::SeqCst);
    h.rotate_recovery_key()?;

    // The surviving revocation opens a new epoch. Publish its recovery
    // envelope in an isolated copy so G never imports R's competing suffix.
    let g_store_path = root.join("g-store");
    copy_closed_vault(&store_path, &g_store_path)?;
    let g_store = DirectoryObjectStore::open(&g_store_path, ObjectStoreLimits::default())?;
    configure_test_store(&g, &g_store, false)?;
    g.flush_pending_records()?;
    VaultSyncEngine::new(&g, &g_store)
        .with_maintenance_options(cipherfs::sync::StoreMaintenanceOptions {
            checkpoint_publication_enabled: false,
            checkpoint_bootstrap_enabled: false,
            ..Default::default()
        })
        .synchronize()?;
    merge_immutable_objects(&g_store_path.join("r"), &store_path.join("r"))?;
    let r_store_path = root.join("r-store");
    copy_closed_vault(&store_path, &r_store_path)?;
    let r_store = DirectoryObjectStore::open(&r_store_path, ObjectStoreLimits::default())?;
    configure_test_store(&r, &r_store, false)?;
    r.flush_pending_records()?;
    VaultSyncEngine::new(&r, &r_store)
        .with_maintenance_options(cipherfs::sync::StoreMaintenanceOptions {
            checkpoint_publication_enabled: false,
            checkpoint_bootstrap_enabled: false,
            ..Default::default()
        })
        .synchronize()?;
    merge_immutable_objects(&r_store_path.join("r"), &store_path.join("r"))?;
    let control_path = root.join("without-h-rotation");
    copy_closed_vault(&store_path, &control_path)?;
    let control_store = DirectoryObjectStore::open(&control_path, ObjectStoreLimits::default())?;

    // Publish the three isolated signed suffixes without syncing a branch
    // against another branch before the cold reader resolves authority.
    let mut originals = BTreeMap::new();
    for vault in [&r, &g, &h] {
        for (name, wire) in vault.export_segments_since(&[])? {
            if let ObjectName::Segment { device, seq, .. } = name {
                let old = originals.insert((device, seq), wire.clone());
                if let Some(old) = old {
                    assert_eq!(old, wire);
                }
            }
        }
    }
    for ((device, seq), wire) in originals {
        let bytes = container::encode(&[wire.as_slice()])?;
        let name = ObjectName::segment_container(device, seq, seq, &bytes)?;
        store.put(&name, &mut bytes.as_slice())?;
        if device != h_id || seq <= h_base_seq {
            control_store.put(&name, &mut bytes.as_slice())?;
        }
    }
    let id = VaultSyncEngine::new(&a, &store).store_id()?;
    let mut init = a.init_info()?;
    init.stores = vec![StoreConfig::new(
        id,
        StoreLocation::Directory {
            path: store_path.clone(),
            cloud_folder: false,
        },
    )];
    let mut control_init = init.clone();
    control_init.stores = vec![StoreConfig::new(
        id,
        StoreLocation::Directory {
            path: control_path,
            cloud_folder: false,
        },
    )];
    let control = cipherfs::sync::stores::join_with_recovery_key(
        root.join("control"),
        "pw",
        "control cold join",
        &control_init,
        &recovery,
    )?;
    assert!(control.is_member(&r.device_id()?)?);
    write_recovery_inputs(&root, &a, &recovery)?;
    std::fs::write(
        root.join("expected.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "r": hex::encode(r.device_id()?.0),
            "g": hex::encode(g.device_id()?.0),
            "h": hex::encode(h.device_id()?.0),
        }))?,
    )?;
    let first = cipherfs::sync::stores::join_with_recovery_key(
        root.join("first"),
        "pw",
        "first cold join",
        &init,
        &recovery,
    )?;
    assert!(!first.is_member(&r.device_id()?)?);
    assert!(first.is_member(&g.device_id()?)?);
    assert!(!first.is_member(&h.device_id()?)?);
    first.write_file("after-cycle", b"surviving authority")?;
    exchange(&first)?;
    std::fs::create_dir(root.join("plaintext"))?;
    std::fs::write(root.join("plaintext/after-cycle"), b"surviving authority")?;
    let second = cipherfs::sync::stores::join_with_recovery_key(
        root.join("second"),
        "pw",
        "second cold join",
        &init,
        &recovery,
    )?;
    assert!(!second.is_member(&r.device_id()?)?);
    assert!(second.is_member(&g.device_id()?)?);
    assert!(!second.is_member(&h.device_id()?)?);
    assert_eq!(second.read_file("after-cycle")?, b"surviving authority");
    Ok(())
}

#[test]
fn store_recovery_voids_looping_paired_admission_and_can_join_again() -> TestResult {
    use cipherfs::core::index::{ObjectName, container};
    use cipherfs::core::storage::{StoreConfig, StoreLocation};
    use std::collections::BTreeMap;
    use std::sync::atomic::Ordering;
    use std::time::{SystemTime, UNIX_EPOCH};

    let temporary = tempfile::tempdir()?;
    let root = std::env::var_os("CIPHERFS_STORE_AUTHORITY_FIXTURE_PATH")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| temporary.path().to_path_buf())
        .join("paired-cycle-store");
    let store_path = root.join("store");
    std::fs::create_dir_all(&store_path)?;
    let store = DirectoryObjectStore::open(&store_path, ObjectStoreLimits::default())?;
    let options = || cipherfs::sync::StoreMaintenanceOptions {
        checkpoint_publication_enabled: false,
        checkpoint_bootstrap_enabled: false,
        ..Default::default()
    };
    let exchange = |vault: &Vault, store: &DirectoryObjectStore| -> TestResult {
        configure_test_store(vault, store, false)?;
        for _ in 0..8 {
            vault.flush_pending_records()?;
            VaultSyncEngine::new(vault, store)
                .with_maintenance_options(options())
                .synchronize()?;
            if vault.pending_record_count()? == 0 {
                return Ok(());
            }
        }
        Err("Paired cycle fixture publication did not settle".into())
    };
    // Every device is paired. A pairs P, S and Q, and all of them publish
    // before Q pairs Z, so S never sees Z's admission.
    let (a, recovery) = Vault::create_with_recovery_key(root.join("a"), "pw")?;
    let p = enroll(&a, &root.join("p"), "P")?;
    let s = enroll(&a, &root.join("s"), "S")?;
    let q = enroll(&a, &root.join("q"), "Q")?;
    for vault in [&a, &p, &s, &q, &a, &p, &s, &q] {
        exchange(vault, &store)?;
    }
    // Each branch works against its own copy of this store, so that no branch
    // imports another branch's suffix. Z syncs before it acts, as a newly
    // paired device does, and Q's admission of Z stays on Z's copy.
    let mut copies = Vec::new();
    for name in ["z", "p", "s"] {
        let copy_path = root.join(format!("{name}-store"));
        copy_closed_vault(&store_path, &copy_path)?;
        let copy = DirectoryObjectStore::open(&copy_path, ObjectStoreLimits::default())?;
        copies.push((copy_path, copy));
    }
    let z = enroll(&q, &root.join("z"), "Z")?;
    exchange(&z, &copies[0].1)?;
    let now = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
    let clock = Arc::new(FixtureClock(std::sync::atomic::AtomicU64::new(now)));
    for vault in [&z, &p, &s] {
        vault.set_clock(clock.clone())?;
    }
    // Z cuts P below P's revocation, P cuts S below S's revocation, and S
    // cuts Q below Q's admission of Z, in this canonical order.
    z.revoke_device(p.device_id()?)?;
    clock.0.fetch_add(10, Ordering::SeqCst);
    p.revoke_device(s.device_id()?)?;
    clock.0.fetch_add(10, Ordering::SeqCst);
    s.revoke_device(q.device_id()?)?;

    // Each revocation opens a new epoch. Publish its recovery envelope on the
    // branch's own copy and bring only the envelopes back.
    for (vault, (copy_path, copy)) in [&z, &p, &s].into_iter().zip(&copies) {
        exchange(vault, copy)?;
        merge_immutable_objects(&copy_path.join("r"), &store_path.join("r"))?;
    }
    // Publish the signed branches, Q's admission of Z included, without
    // syncing any branch against another before the cold reader resolves them.
    let mut originals = BTreeMap::new();
    for vault in [&z, &p, &s, &q] {
        for (name, wire) in vault.export_segments_since(&[])? {
            if let ObjectName::Segment { device, seq, .. } = name {
                if let Some(old) = originals.insert((device, seq), wire.clone()) {
                    assert_eq!(old, wire);
                }
            }
        }
    }
    for ((device, seq), wire) in originals {
        let bytes = container::encode(&[wire.as_slice()])?;
        let name = ObjectName::segment_container(device, seq, seq, &bytes)?;
        store.put(&name, &mut bytes.as_slice())?;
    }
    let mut init = a.init_info()?;
    init.stores = vec![StoreConfig::new(
        VaultSyncEngine::new(&a, &store).store_id()?,
        StoreLocation::Directory {
            path: store_path.clone(),
            cloud_folder: false,
        },
    )];
    write_recovery_inputs(&root, &a, &recovery)?;
    let (p_id, s_id, q_id, z_id) = (
        p.device_id()?,
        s.device_id()?,
        q.device_id()?,
        z.device_id()?,
    );
    std::fs::write(
        root.join("expected.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "p": hex::encode(p_id.0),
            "s": hex::encode(s_id.0),
            "q": hex::encode(q_id.0),
            "z": hex::encode(z_id.0),
        }))?,
    )?;
    // The looping admission of Z is void: P's revocation holds, S's lies
    // above S's cutoff and Q keeps its position.
    let check = |vault: &Vault, name: &str| -> TestResult {
        assert!(!vault.is_member(&z_id)?, "{name}: Z admitted");
        assert!(vault.is_member(&p_id)?, "{name}: P revoked");
        assert!(!vault.is_member(&s_id)?, "{name}: S kept");
        assert!(vault.is_member(&q_id)?, "{name}: Q revoked");
        Ok(())
    };
    let first = cipherfs::sync::stores::join_with_recovery_key(
        root.join("first"),
        "pw",
        "first cold join",
        &init,
        &recovery,
    )?;
    check(&first, "first")?;
    first.write_file("after-cycle", b"surviving paired authority")?;
    exchange(&first, &store)?;
    std::fs::create_dir(root.join("plaintext"))?;
    std::fs::write(
        root.join("plaintext/after-cycle"),
        b"surviving paired authority",
    )?;
    let second = cipherfs::sync::stores::join_with_recovery_key(
        root.join("second"),
        "pw",
        "second cold join",
        &init,
        &recovery,
    )?;
    check(&second, "second")?;
    assert_eq!(
        second.read_file("after-cycle")?,
        b"surviving paired authority"
    );
    Ok(())
}

#[test]
fn store_recovery_merges_parallel_epoch_openings() -> TestResult {
    use cipherfs::core::index::IndexRecord;
    use std::sync::atomic::Ordering;
    use std::time::{SystemTime, UNIX_EPOCH};

    let temporary = tempfile::tempdir()?;
    let root = std::env::var_os("CIPHERFS_STORE_AUTHORITY_FIXTURE_PATH")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| temporary.path().join("fixtures"))
        .join("epoch-merge");
    std::fs::create_dir_all(root.join("store"))?;
    let store = Arc::new(DirectoryObjectStore::open(
        root.join("store"),
        ObjectStoreLimits::default(),
    )?);
    let (a, recovery) = Vault::create_with_recovery_key(root.join("a"), "pw")?;
    let now = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
    let clock = Arc::new(FixtureClock(std::sync::atomic::AtomicU64::new(now)));
    a.set_clock(clock.clone())?;
    a.set_vault_policy(VaultPolicy {
        key_epoch_rotation_ms: cipherfs::core::DAY_MS,
        ..a.vault_policy()?
    })?;
    let b = enroll(&a, &root.join("b"), "parallel writer")?;
    b.set_clock(clock.clone())?;
    register_store_content_source(&a, store.clone())?;
    register_store_content_source(&b, store.clone())?;
    a.write_file("early", b"before the two openings")?;
    sync(&a, &store)?;
    sync(&b, &store)?;
    sync(&a, &store)?;

    clock.0.fetch_add(2 * 86_400_000, Ordering::SeqCst);
    assert!(a.rotate_epoch_if_due()?);
    assert!(b.rotate_epoch_if_due()?);
    let left = a.current_epoch()?;
    let right = b.current_epoch()?;
    assert_ne!(left, right);
    a.write_file("left", b"first parallel opening")?;
    b.write_file("right", b"second parallel opening")?;
    sync(&a, &store)?;
    sync(&b, &store)?;
    sync(&a, &store)?;
    assert!(a.has_epoch_key(left)? && a.has_epoch_key(right)?);

    clock.0.fetch_add(86_400_000, Ordering::SeqCst);
    assert!(a.rotate_epoch_if_due()?);
    let merged = a.current_epoch()?;
    let author = a.device_id()?;
    let tip = a
        .local_frontier()?
        .into_iter()
        .find(|tip| tip.device == author)
        .ok_or("Missing author tip for the merged epoch")?;
    let (name, wire) = a
        .segment(&author, tip.seq)?
        .ok_or("Missing merged source")?;
    let source = a
        .inspect_checkpoint_source_envelope(name, &wire)?
        .ok_or("Cannot open the merged source")?;
    let mut expected_parents = [left, right];
    expected_parents.sort();
    assert!(source.records.iter().any(|record| matches!(
        record,
        IndexRecord::EpochKeys { epoch, parents, .. }
            if *epoch == merged && parents.as_slice() == expected_parents
    )));
    a.write_file("merged", b"after the merged opening")?;
    sync(&a, &store)?;
    let report = a.export_plaintext(root.join("plaintext"), ExportOptions::default())?;
    assert!(report.missing_content.is_empty());
    assert_eq!(a.read_file("right")?, b"second parallel opening");
    write_recovery_inputs(&root, &a, &recovery)
}

#[test]
fn store_recovery_reads_originals_from_revoked_rotators_epochs() -> TestResult {
    historical_epoch_store("historical-epochs", false)
}

#[test]
fn store_recovery_reads_survivor_originals_after_mutual_revocation() -> TestResult {
    historical_epoch_store("mutual-revocation-history", true)
}

fn historical_epoch_store(case: &str, mutual: bool) -> TestResult {
    use cipherfs::core::storage::{StoreConfig, StoreLocation};
    use std::sync::atomic::Ordering;
    use std::time::{SystemTime, UNIX_EPOCH};

    let temporary = tempfile::tempdir()?;
    let root = std::env::var_os("CIPHERFS_STORE_AUTHORITY_FIXTURE_PATH")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| temporary.path().join("fixtures"))
        .join(case);
    let store_path = root.join("store");
    std::fs::create_dir_all(&store_path)?;
    let store = Arc::new(DirectoryObjectStore::open(
        &store_path,
        ObjectStoreLimits::default(),
    )?);
    let now = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?
        .saturating_sub(365 * cipherfs::core::DAY_MS);
    let clock = Arc::new(FixtureClock(std::sync::atomic::AtomicU64::new(now)));
    let owner = Vault::create_with_clock(root.join("owner"), "pw", clock.clone())?;
    let recovery = owner.set_up_recovery_key()?;
    write_recovery_inputs(&root, &owner, &recovery)?;
    owner.set_vault_policy(VaultPolicy {
        key_epoch_rotation_ms: cipherfs::core::DAY_MS,
        ..owner.vault_policy()?
    })?;
    let rotator = enroll(&owner, &root.join("rotator"), "revoked rotator")?;
    let writer = enroll(&owner, &root.join("writer"), "surviving writer")?;
    rotator.set_clock(clock.clone())?;
    writer.set_clock(clock.clone())?;
    // Keep the two histories unanchored until all originals converge.
    let log_sync = |vault: &Vault| -> TestResult {
        configure_test_store(vault, &*store, false)?;
        let engine = VaultSyncEngine::new(vault, &*store).with_maintenance_options(
            cipherfs::sync::StoreMaintenanceOptions {
                checkpoint_publication_enabled: false,
                checkpoint_bootstrap_enabled: false,
                ..Default::default()
            },
        );
        for _ in 0..8 {
            vault.flush_pending_records()?;
            engine.synchronize()?;
            if vault.pending_record_count()? == 0 {
                return Ok(());
            }
        }
        Err("Historical fixture log publication did not settle".into())
    };
    for vault in [&owner, &rotator, &writer] {
        register_store_content_source(vault, store.clone())?;
        log_sync(vault).map_err(|error| format!("{case} initial publication: {error}"))?;
    }
    log_sync(&owner).map_err(|error| format!("{case} setup owner: {error}"))?;
    owner.revoke_device(rotator.device_id()?)?;
    if mutual {
        rotator.revoke_device(owner.device_id()?)?;
    }
    let (owner, rotator) = if mutual && rotator.device_id()? < owner.device_id()? {
        (&rotator, &owner)
    } else {
        (&owner, &rotator)
    };
    let revoked_id = rotator.device_id()?;
    clock.0.fetch_add(2 * 86_400_000, Ordering::SeqCst);
    assert!(rotator.rotate_epoch_if_due()?);
    rotator.write_file("revoked-tail", b"no effect beyond the cutoff")?;
    log_sync(rotator).map_err(|error| format!("{case} losing publication: {error}"))?;
    log_sync(&writer).map_err(|error| format!("{case} survivor publication: {error}"))?;
    writer.write_file("first", b"surviving signature in first discarded epoch")?;
    log_sync(&writer).map_err(|error| format!("{case} survivor publication: {error}"))?;
    clock.0.fetch_add(2 * 86_400_000, Ordering::SeqCst);
    if mutual {
        let discarded = rotator.rotate_recovery_key()?;
        assert_ne!(discarded.public_key(), recovery.public_key());
    } else {
        assert!(rotator.rotate_epoch_if_due()?);
    }
    log_sync(rotator).map_err(|error| format!("{case} losing publication: {error}"))?;
    log_sync(&writer).map_err(|error| format!("{case} survivor publication: {error}"))?;
    writer.write_file("second", b"surviving signature in second discarded epoch")?;
    log_sync(&writer).map_err(|error| format!("{case} survivor publication: {error}"))?;

    log_sync(owner).map_err(|error| format!("{case} winning publication: {error}"))?;
    log_sync(&writer).map_err(|error| format!("{case} survivor publication: {error}"))?;
    writer.write_file("third", b"surviving signature after repair")?;
    log_sync(&writer).map_err(|error| format!("{case} survivor publication: {error}"))?;
    log_sync(owner).map_err(|error| format!("{case} winning publication: {error}"))?;
    assert!(!owner.is_member(&revoked_id)?);
    let expected = owner
        .export_plaintext(root.join("plaintext"), ExportOptions::default())
        .map_err(|error| format!("{case} owner export: {error}"))?;
    assert!(expected.missing_content.is_empty());
    let writer_id = writer.device_id()?;
    let writer_tip = writer
        .local_frontier()?
        .into_iter()
        .find(|tip| tip.device == writer_id)
        .ok_or("missing survivor position")?;
    let mut init = owner.init_info()?;
    let store_id = VaultSyncEngine::new(owner, &*store).store_id()?;
    init.stores = vec![StoreConfig::new(
        store_id,
        StoreLocation::Directory {
            path: store_path.clone(),
            cloud_folder: false,
        },
    )];
    // The pre-anchor recovery reader may write its own introduction. Keep
    // that identity outside the store that will run the anchor quorum.
    let pre_anchor_path = root.join("pre-anchor-store");
    copy_closed_vault(&store_path, &pre_anchor_path)?;
    let native_pre_anchor_path = root.join("native-pre-anchor-store");
    copy_closed_vault(&pre_anchor_path, &native_pre_anchor_path)?;
    let mut pre_anchor_init = init.clone();
    pre_anchor_init.stores = vec![StoreConfig::new(
        store_id,
        StoreLocation::Directory {
            path: native_pre_anchor_path,
            cloud_folder: false,
        },
    )];
    let before_anchor = cipherfs::sync::stores::join_with_recovery_key(
        root.join("cold-before-anchor"),
        "pw",
        "before anchor",
        &pre_anchor_init,
        &recovery,
    )
    .map_err(|error| format!("{case} native recovery before anchor: {error}"))?;
    assert_eq!(
        before_anchor
            .read_file("first")
            .map_err(|error| format!("{case} cold before anchor read first: {error}"))?,
        b"surviving signature in first discarded epoch"
    );
    assert_eq!(
        before_anchor
            .read_file("second")
            .map_err(|error| format!("{case} cold before anchor read second: {error}"))?,
        b"surviving signature in second discarded epoch"
    );

    // Set a low publication threshold explicitly. Disable scheduled rotation
    // while advancing the independent verification clock.
    owner.set_vault_policy(VaultPolicy {
        key_epoch_rotation_ms: 0,
        ..owner.vault_policy()?
    })?;
    log_sync(owner).map_err(|error| format!("{case} winning publication: {error}"))?;
    log_sync(&writer).map_err(|error| format!("{case} survivor publication: {error}"))?;
    let options = cipherfs::sync::StoreMaintenanceOptions {
        checkpoint_min_new_segments_count: 1,
        checkpoint_min_interval_ms: 0,
        finality_application_profile_enabled: true,
        ..Default::default()
    };
    let a = VaultSyncEngine::new(owner, &*store).with_maintenance_options(options);
    let b = VaultSyncEngine::new(&writer, &*store).with_maintenance_options(options);
    clock.0.fetch_add(25 * 60 * 60 * 1000, Ordering::SeqCst);
    for _ in 0..64 {
        a.synchronize()
            .map_err(|error| format!("{case} anchor on owner: {error:?}"))?;
        b.synchronize()
            .map_err(|error| format!("{case} anchor on survivor: {error:?}"))?;
        if let Some(head) = owner.finality_head()?
            && head
                .frontier
                .iter()
                .any(|tip| tip.device == writer_id && tip.seq >= writer_tip.seq)
            && writer.finality_head()?.as_ref() == Some(&head)
        {
            break;
        }
        clock.0.fetch_add(4 * 60 * 60 * 1000, Ordering::SeqCst);
    }
    let anchor = owner
        .finality_head()?
        .ok_or("missing historical epoch anchor")?;
    assert!(
        anchor
            .frontier
            .iter()
            .any(|tip| tip.device == writer_id && tip.seq >= writer_tip.seq)
    );
    assert_eq!(writer.finality_head()?, Some(anchor.clone()));
    let pending = PendingDevice::new("admitted after history repair and anchor")?;
    let bundle = owner.enroll_device(&pending.request()?)?;
    sync(owner, &store)?;
    let limits = LogicalArtifactLimits::default();
    let filter = pending.enrollment_archive_carrier_filter(
        &bundle,
        limits,
        anchor.checkpoint,
        anchor.previous_anchor,
    )?;
    let mut carriers = Vec::new();
    for (_, bytes) in owner.export_segments_since(&[])? {
        if filter(&bytes)?.is_some() {
            carriers.push(bytes);
        }
    }
    let joined = pending
        .complete_from_archive_suffix(
            root.join("joined"),
            "pw",
            &bundle,
            limits,
            &carriers,
            &mut |name| match store
                .get(name)
                .map_err(|error| cipherfs::core::Error::Other(error.to_string()))?
            {
                cipherfs::sync::Fetch::Found(bytes) => Ok(Some(bytes)),
                cipherfs::sync::Fetch::NotArrived => Ok(None),
            },
        )
        .map_err(|error| format!("{case} admission after anchor: {error}"))?;
    joined
        .start_store_checkpoint_bootstrap(store_id, anchor.checkpoint)
        .map_err(|error| format!("{case} start paired checkpoint: {error}"))?;
    for _ in 0..8 {
        sync(&joined, &store)
            .map_err(|error| format!("{case} synchronize paired checkpoint: {error}"))?;
        if joined.enrollment_anchor_pending()?.is_none() {
            break;
        }
    }
    assert_eq!(joined.finality_head()?, Some(anchor.clone()));
    register_store_content_source(&joined, store.clone())?;
    let cold = cipherfs::sync::stores::join_with_recovery_key(
        root.join("cold"),
        "pw",
        "cold historical recovery",
        &init,
        &recovery,
    )
    .map_err(|error| format!("{case} native recovery after anchor: {error}"))?;
    assert_eq!(cold.finality_head()?, Some(anchor));
    for (name, reader) in [("owner", owner), ("joined", &joined), ("cold", &cold)] {
        assert!(reader.read_file("revoked-tail").is_err());
        assert_eq!(
            reader
                .read_file("first")
                .map_err(|error| format!("{case} {name} read first: {error}"))?,
            b"surviving signature in first discarded epoch"
        );
        assert_eq!(
            reader
                .read_file("second")
                .map_err(|error| format!("{case} {name} read second: {error}"))?,
            b"surviving signature in second discarded epoch"
        );
        assert_eq!(
            reader
                .read_file("third")
                .map_err(|error| format!("{case} {name} read third: {error}"))?,
            b"surviving signature after repair"
        );
    }
    Ok(())
}

#[test]
fn store_recovery_claim_activation_admits_child_and_later_epoch() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let root = std::env::var_os("CIPHERFS_STORE_AUTHORITY_FIXTURE_PATH")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| temporary.path().join("fixtures"))
        .join("claim-activation");
    std::fs::create_dir_all(root.parent().ok_or("Fixture parent missing")?)?;
    std::fs::create_dir(&root)?;
    let root = root.canonicalize()?;
    std::fs::create_dir(root.join("store"))?;
    let store = Arc::new(DirectoryObjectStore::open(
        root.join("store"),
        ObjectStoreLimits::default(),
    )?);
    let start_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(1_700_000_000_000, |d| d.as_millis() as u64);
    let clock = Arc::new(FixtureClock(std::sync::atomic::AtomicU64::new(start_ms)));
    let (a, original_recovery) = Vault::create_with_recovery_key(root.join("a"), "pw")?;
    a.set_clock(clock.clone())?;
    sync(&a, &store)?;
    let r = Vault::join_with_recovery_key(
        root.join("r"),
        "pw",
        "claimant",
        &a.init_info()?,
        &original_recovery,
        &a.recovery_join_objects(LogicalArtifactLimits::default())?,
        LogicalArtifactLimits::default(),
    )?;
    r.set_clock(clock.clone())?;
    register_store_content_source(&r, store.clone())?;
    sync(&r, &store)?;
    r.recovery_claim()?;
    sync(&r, &store)?;
    clock
        .0
        .fetch_add(7 * 86_400_000, std::sync::atomic::Ordering::SeqCst);
    if !r.activate_recovery_claim()? {
        return Err("Recovery claim did not activate".into());
    }
    sync(&r, &store)?;
    let child = enroll(&r, &root.join("child"), "claim child")?;
    child.put_object(b"claim\0child", b"child of activated recovery manager")?;
    sync(&r, &store)?;
    sync(&child, &store)?;
    sync(&r, &store)?;
    let current_recovery = r.rotate_recovery_key()?;
    r.put_object(b"claim\0later-epoch", b"new recovery epoch bytes")?;
    sync(&r, &store)?;
    r.export_plaintext(root.join("plaintext"), ExportOptions::default())?;
    write_recovery_inputs(&root, &r, &current_recovery)?;
    child.close()?;
    r.close()?;
    a.close()?;
    Ok(())
}

#[test]
fn store_recovery_later_objection_removes_claim_descendant() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let root = std::env::var_os("CIPHERFS_STORE_AUTHORITY_FIXTURE_PATH")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| temporary.path().join("fixtures"))
        .join("claim-objection");
    std::fs::create_dir_all(root.parent().ok_or("Fixture parent missing")?)?;
    std::fs::create_dir(&root)?;
    let root = root.canonicalize()?;
    std::fs::create_dir(root.join("store"))?;
    let store = Arc::new(DirectoryObjectStore::open(
        root.join("store"),
        ObjectStoreLimits::default(),
    )?);
    let start_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(1_700_000_000_000, |d| d.as_millis() as u64);
    let clock = Arc::new(FixtureClock(std::sync::atomic::AtomicU64::new(start_ms)));
    let (a, recovery) = Vault::create_with_recovery_key(root.join("a"), "pw")?;
    a.set_clock(clock.clone())?;
    a.set_vault_policy(VaultPolicy {
        recovery_notice_ms: 2 * cipherfs::core::DAY_MS,
        ..Default::default()
    })?;
    sync(&a, &store)?;
    let r = Vault::join_with_recovery_key(
        root.join("r"),
        "pw",
        "claimant",
        &a.init_info()?,
        &recovery,
        &a.recovery_join_objects(LogicalArtifactLimits::default())?,
        LogicalArtifactLimits::default(),
    )?;
    r.set_clock(clock.clone())?;
    register_store_content_source(&r, store.clone())?;
    sync(&r, &store)?;
    let claim = r.recovery_claim()?;
    sync(&r, &store)?;
    clock
        .0
        .fetch_add(2 * 86_400_000, std::sync::atomic::Ordering::SeqCst);
    if !r.activate_recovery_claim()? {
        return Err("Recovery claim did not activate".into());
    }
    sync(&r, &store)?;
    let child = enroll(&r, &root.join("child"), "claim child")?;
    child.put_object(b"claim\0removed-child", b"vetoed management child")?;
    sync(&r, &store)?;
    sync(&child, &store)?;
    sync(&a, &store)?;
    a.object_recovery_claim(&claim)?;
    sync(&a, &store)?;
    sync(&r, &store)?;
    if a.get_object(b"claim\0removed-child").is_ok() {
        return Err("Objected claim descendant remained visible".into());
    }
    a.export_plaintext(root.join("plaintext"), ExportOptions::default())?;
    write_recovery_inputs(&root, &a, &recovery)?;
    child.close()?;
    r.close()?;
    a.close()?;
    Ok(())
}

#[test]
fn store_recovery_ratified_management_survives_rotation_but_stale_unratified_admission_does_not()
-> TestResult {
    let temporary = tempfile::tempdir()?;
    let root = std::env::var_os("CIPHERFS_STORE_AUTHORITY_FIXTURE_PATH")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| temporary.path().join("fixtures"))
        .join("ratified-rotation");
    std::fs::create_dir_all(root.parent().ok_or("Fixture parent missing")?)?;
    std::fs::create_dir(&root)?;
    let root = root.canonicalize()?;
    std::fs::create_dir(root.join("store"))?;
    let store = Arc::new(DirectoryObjectStore::open(
        root.join("store"),
        ObjectStoreLimits::default(),
    )?);
    let (a, old_recovery) = Vault::create_with_recovery_key(root.join("a"), "pw")?;
    register_store_content_source(&a, store.clone())?;
    a.put_object(b"original\0before-rotation", b"original member bytes")?;
    sync(&a, &store)?;
    let r = Vault::join_with_recovery_key(
        root.join("r"),
        "pw",
        "independently ratified",
        &a.init_info()?,
        &old_recovery,
        &a.recovery_join_objects(LogicalArtifactLimits::default())?,
        LogicalArtifactLimits::default(),
    )?;
    sync(&r, &store)?;
    sync(&a, &store)?;
    sync(&r, &store)?;
    let d = enroll(&r, &root.join("d"), "legitimate child of ratified manager")?;
    d.put_object(
        b"ratified\0child",
        b"management granted before this introduction",
    )?;
    sync(&r, &store)?;
    sync(&d, &store)?;
    sync(&a, &store)?;
    let stale = Vault::join_with_recovery_key(
        root.join("stale"),
        "pw",
        "unratified old recovery",
        &a.init_info()?,
        &old_recovery,
        &a.recovery_join_objects(LogicalArtifactLimits::default())?,
        LogicalArtifactLimits::default(),
    )?;
    stale.put_object(
        b"stale\0unratified",
        b"old proof must not survive independent rotation",
    )?;
    sync(&stale, &store)?;
    // A has not seen this admission and therefore cannot have ratified it.
    let recovery = a.rotate_recovery_key()?;
    a.put_object(b"rotated\0epoch", b"new recovery authority bytes")?;
    sync(&a, &store)?;
    assert!(a.is_member(&r.device_id()?)?);
    assert!(a.is_member(&d.device_id()?)?);
    assert!(!a.is_member(&stale.device_id()?)?);
    assert!(a.get_object(b"stale\0unratified").is_err());
    assert_eq!(
        a.get_object(b"ratified\0child")?,
        b"management granted before this introduction"
    );
    assert_eq!(
        a.get_object(b"rotated\0epoch")?,
        b"new recovery authority bytes"
    );
    a.export_plaintext(root.join("plaintext"), ExportOptions::default())?;
    write_recovery_inputs(&root, &a, &recovery)?;
    stale.close()?;
    d.close()?;
    r.close()?;
    a.close()?;
    Ok(())
}

#[test]
fn store_recovery_provisional_management_does_not_gain_retroactive_ratification() -> TestResult {
    use cipherfs::core::crypto::DeviceKey;
    use cipherfs::core::index::{AuthorityRef, IndexRecord, ObjectName, segment};
    use cipherfs::core::wire::generated as pb;
    let temporary = tempfile::tempdir()?;
    let root = std::env::var_os("CIPHERFS_STORE_AUTHORITY_FIXTURE_PATH")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| temporary.path().join("fixtures"))
        .join("provisional");
    std::fs::create_dir_all(root.parent().ok_or("Fixture parent missing")?)?;
    std::fs::create_dir(&root)?;
    let root = root.canonicalize()?;
    std::fs::create_dir(root.join("store"))?;
    let store = Arc::new(DirectoryObjectStore::open(
        root.join("store"),
        ObjectStoreLimits::default(),
    )?);
    let (a, recovery) = Vault::create_with_recovery_key(root.join("a"), "pw")?;
    a.put_object(b"original\0member", b"original member remains readable")?;
    let c = enroll(&a, &root.join("c"), "victim of provisional manager")?;
    let c_id = c.device_id()?;
    sync(&a, &store)?;
    let init = a.init_info()?;
    let (_, recovery_wire) = a
        .recovery_envelope(LogicalArtifactLimits::default())?
        .ok_or("Recovery envelope missing")?;
    a.close()?;
    // Obtain a valid native management record pair in a closed private copy.
    // Its A-signed source is never imported or uploaded to the fixture store.
    copy_closed_vault(&root.join("a"), &root.join("template"))?;
    let template = Vault::open(root.join("template"), "pw")
        .map_err(|error| format!("Open provisional authority template: {error}"))?;
    template.revoke_device(c_id)?;
    let mut controls = None;
    for (name, bytes) in template.export_segments_since(&[])? {
        let source = template
            .inspect_checkpoint_source_envelope(name, &bytes)?
            .ok_or("Template source epoch missing")?;
        if source
            .records
            .iter()
            .any(|record| matches!(record, IndexRecord::Revoke { device } if *device == c_id))
        {
            controls = Some(source.records.clone());
        }
    }
    template.close()?;
    let a = Vault::open(root.join("a"), "pw")
        .map_err(|error| format!("Reopen original provisional authority vault: {error}"))?;
    register_store_content_source(&a, store.clone())?;
    let r = Vault::join_with_recovery_key(
        root.join("r"),
        "pw",
        "provisional signer",
        &init,
        &recovery,
        &a.recovery_join_objects(LogicalArtifactLimits::default())?,
        LogicalArtifactLimits::default(),
    )
    .map_err(|error| format!("Join provisional recovery device: {error}"))?;
    sync(&r, &store)?;
    assert!(r.revoke_device(c_id).is_err());
    let mut source = None;
    let mut own_authority = None;
    for (name, bytes) in r.export_segments_since(&[])? {
        let decoded = r
            .inspect_checkpoint_source_envelope(name, &bytes)?
            .ok_or("Recovery source epoch missing")?;
        if decoded.device == r.device_id()? {
            a.import_segment(&bytes)?;
            if decoded.records.iter().any(|record| matches!(record, IndexRecord::Member(member) if member.device == decoded.device)) {
                own_authority = Some(AuthorityRef { device: decoded.device,
                    authority_seq: decoded.causality.authority.sequence,
                    segment_seq: decoded.seq, hash: segment::segment_hash(&bytes) });
            }
            source = Some((decoded, bytes));
        }
    }
    let (mut forged, original) = source.ok_or("Recovery self-admission missing")?;
    let own_authority = own_authority.ok_or("Own permission source missing")?;
    assert_eq!(own_authority.segment_seq, 1);
    let previous_hash = segment::segment_hash(&original);
    let previous_seq = forged.seq;
    forged.seq += 1;
    forged.prev = Some(previous_hash);
    forged.causality.authority.previous = Some(own_authority);
    forged.causality.authority.sequence += 1;
    assert_eq!(previous_seq + 1, forged.seq);
    forged.records = controls.ok_or("Native control pair missing")?;
    forged.record_bodies.clear();
    forged.record_commits.clear();
    forged.prepare_record_bodies()?;
    let sig_start = recovery_wire.len() - 64;
    let prefix = &recovery_wire[..80];
    let body = pb::RecoveryPayload::decode(&recovery_wire[80..sig_start])?;
    // Recovery setup opens a new epoch in the author's second segment, so
    // the envelope is sealed to that epoch rather than the initial one.
    let mut aad = Vec::with_capacity(80 + 4 + 32);
    aad.extend_from_slice(prefix);
    aad.extend_from_slice(&1u32.to_be_bytes());
    aad.extend_from_slice(
        &body
            .key_epoch
            .as_ref()
            .ok_or("Envelope epoch missing")?
            .value,
    );
    let keys = recovery.open_sealed(
        &body
            .sealed_keys
            .ok_or("Sealed keys missing")?
            .encode_to_vec(),
        cipherfs::core::format::labels::RECOVERY_BUNDLE,
        &aad,
    )?;
    let keys = pb::EpochKeyBundle::decode(keys.as_slice())?;
    let source_key: [u8; 32] = keys
        .keys
        .iter()
        .find(|key| {
            key.key_epoch
                .as_ref()
                .is_some_and(|id| id.value == forged.epoch.0)
        })
        .ok_or("Source epoch key missing")?
        .key_secret
        .as_slice()
        .try_into()?;
    let signer = DeviceKey::from_seed(&*r.device_secret_seed()?)?;
    let wire = segment::encode(&forged, &segment::index_key(&source_key), &signer)?;
    let epoch = a.current_epoch()?;
    assert_eq!(
        a.import_segment(&wire)?,
        cipherfs::core::ImportOutcome::Imported
    );
    assert!(a.is_member(&c_id)?);
    assert_eq!(a.current_epoch()?, epoch);
    let name = ObjectName::Segment {
        device: forged.device,
        seq: forged.seq,
        hash: segment::segment_hash(&wire),
        len: wire.len() as u64,
    };
    store.put(&name, &mut wire.as_slice())?;
    c.put_object(
        b"provisional\0victim",
        b"provisional management must not erase this body",
    )?;
    sync(&c, &store)?;
    sync(&a, &store)?;
    // Any later core ratification is outside the forged source's signed past.
    assert!(a.is_member(&c_id)?);
    assert_eq!(
        a.get_object(b"provisional\0victim")?,
        b"provisional management must not erase this body"
    );
    a.export_plaintext(root.join("plaintext"), ExportOptions::default())?;
    write_recovery_inputs(&root, &a, &recovery)?;
    r.close()?;
    c.close()?;
    a.close()?;
    Ok(())
}

#[test]
fn store_recovery_revoked_introducer_cannot_admit_a_descendant_above_cutoff() -> TestResult {
    let temporary = tempfile::tempdir()?;
    let root = std::env::var_os("CIPHERFS_STORE_AUTHORITY_FIXTURE_PATH")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| temporary.path().join("fixtures"))
        .join("cascade");
    std::fs::create_dir_all(root.parent().ok_or("Fixture parent missing")?)?;
    std::fs::create_dir(&root)?;
    let root = root.canonicalize()?;
    std::fs::create_dir(root.join("store"))?;
    let store = Arc::new(DirectoryObjectStore::open(
        root.join("store"),
        ObjectStoreLimits::default(),
    )?);
    let (a, recovery) = Vault::create_with_recovery_key(root.join("a"), "pw")?;
    register_store_content_source(&a, store.clone())?;
    a.put_object(b"retained\0key", b"independent original member")?;
    sync(&a, &store)?;
    let c = enroll(&a, &root.join("c"), "introducer")?;
    c.put_object(
        b"before\0cutoff",
        b"accepted introducer bytes before cutoff",
    )?;
    sync(&c, &store)?;
    sync(&a, &store)?;
    let c_id = c.device_id()?;
    let cutoff = a
        .local_frontier()?
        .into_iter()
        .find(|position| position.device == c_id)
        .ok_or("Introducer was not observed before cutoff")?
        .seq;
    let d = enroll(&c, &root.join("d"), "descendant above cutoff")?;
    d.put_object(
        b"descendant\0key",
        b"must never be exported after the cutoff",
    )?;
    sync(&c, &store)?;
    sync(&d, &store)?;
    assert!(
        c.local_frontier()?
            .iter()
            .any(|position| position.device == c_id && position.seq > cutoff)
    );
    // These are genuine successful old-epoch writes. Only A has not observed
    // the later introduction when it records its exact cutoff.
    assert_eq!(
        d.get_object(b"descendant\0key")?,
        b"must never be exported after the cutoff"
    );
    a.revoke_device(c_id)?;
    sync(&a, &store)?;
    assert!(!a.is_member(&d.device_id()?)?);
    assert!(a.get_object(b"descendant\0key").is_err());
    assert_eq!(
        a.get_object(b"before\0cutoff")?,
        b"accepted introducer bytes before cutoff"
    );
    a.export_plaintext(root.join("plaintext"), ExportOptions::default())?;
    std::fs::write(
        root.join("recovery-key.txt"),
        format!("{}\n", recovery.to_text().expose_secret()),
    )?;
    std::fs::write(
        root.join("init-info.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "format": "cipherfs-init-info", "version": 1, "trust_anchor": a.init_info()?.trust_anchor, "stores": [],
        }))?,
    )?;
    d.close()?;
    c.close()?;
    a.close()?;
    Ok(())
}

#[test]
fn store_recovery_after_ratified_manager_wins_revocation() -> TestResult {
    use cipherfs::core::index::{ObjectName, container};
    use cipherfs::core::storage::{StoreConfig, StoreLocation};
    use std::sync::atomic::Ordering;
    use std::time::{SystemTime, UNIX_EPOCH};

    // Produce all the signed inputs before checking native recovery, so the
    // independent reader can check the same originals even if native fails.
    let temporary = tempfile::tempdir()?;
    let fixtures = std::env::var_os("CIPHERFS_STORE_AUTHORITY_FIXTURE_PATH")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| temporary.path().to_path_buf());
    let mut checks = Vec::new();
    let limits = LogicalArtifactLimits::default();
    for (case, mutual, rotate) in [
        ("ratified-mutual", true, false),
        ("ratified-mutual-rotation", true, true),
        ("ratified-late", false, false),
        ("ratified-late-rotation", false, true),
    ] {
        let root = fixtures.join(case);
        let path = root.join("store");
        std::fs::create_dir_all(&path)?;
        let store = DirectoryObjectStore::open(&path, ObjectStoreLimits::default())?;
        let (a, recovery) = Vault::create_with_recovery_key(root.join("a"), "pw")?;
        let g = enroll(&a, &root.join("g"), "genesis-paired manager")?;
        let r = Vault::join_with_recovery_key(
            root.join("r"),
            "pw",
            "recovery manager",
            &a.init_info()?,
            &recovery,
            &a.recovery_join_objects(limits)?,
            limits,
        )?;
        let now = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
        let clock = Arc::new(FixtureClock(std::sync::atomic::AtomicU64::new(now)));
        for vault in [&a, &g, &r] {
            vault.set_clock(clock.clone())?;
        }
        let options = cipherfs::sync::StoreMaintenanceOptions {
            checkpoint_publication_enabled: false,
            checkpoint_bootstrap_enabled: false,
            ..Default::default()
        };
        let exchange = |vault: &Vault, target: &DirectoryObjectStore| -> TestResult {
            configure_test_store(vault, target, false)?;
            vault.flush_pending_records()?;
            VaultSyncEngine::new(vault, target)
                .with_maintenance_options(options)
                .synchronize()?;
            Ok(())
        };
        for vault in [&a, &g, &r, &a, &g, &r] {
            exchange(vault, &store)?;
        }
        let losing_path = root.join("losing");
        copy_closed_vault(&path, &losing_path)?;
        let losing = DirectoryObjectStore::open(&losing_path, ObjectStoreLimits::default())?;
        let losing_device = g.device_id()?;
        let cutoff = r
            .local_frontier()?
            .into_iter()
            .find(|tip| tip.device == losing_device)
            .map_or(0, |tip| tip.seq);
        clock.0.fetch_add(10, Ordering::SeqCst);
        r.revoke_device(losing_device)?;
        r.flush_pending_records()?;
        if !mutual {
            exchange(&r, &store)?;
        }
        clock.0.fetch_add(10, Ordering::SeqCst);
        g.revoke_device(r.device_id()?)?;
        exchange(&g, &losing)?;
        assert!(!g.is_member(&r.device_id()?)?);
        let discarded_epoch = if rotate {
            let losing_key = g.rotate_recovery_key()?;
            assert_ne!(losing_key.public_key(), recovery.public_key());
            exchange(&g, &losing)?;
            Some(g.current_epoch()?)
        } else {
            None
        };
        let losing_suffix = g.export_segments_since(&[(losing_device, cutoff)])?;
        let tail: Vec<_> = losing_suffix
            .iter()
            .filter_map(|(name, bytes)| match name {
                ObjectName::Segment { device, seq, .. } if *device == losing_device => {
                    Some((*seq, bytes))
                }
                _ => None,
            })
            .collect();
        assert!(!tail.is_empty());
        r.write_file("winner", b"recovery-approved manager wins")?;
        exchange(&r, &store)?;
        exchange(&a, &store)?;
        let id = VaultSyncEngine::new(&r, &store).store_id()?;
        let mut init = r.init_info()?;
        let open_at = |path| {
            StoreConfig::new(
                id,
                StoreLocation::Directory {
                    path,
                    cloud_folder: false,
                },
            )
        };
        init.stores = vec![open_at(path.clone())];
        write_recovery_inputs(&root, &r, &recovery)?;
        std::fs::create_dir(root.join("plaintext"))?;
        std::fs::write(
            root.join("plaintext/winner"),
            b"recovery-approved manager wins",
        )?;

        for anchored in [false, true] {
            if anchored {
                let anchor_options = cipherfs::sync::StoreMaintenanceOptions {
                    checkpoint_min_new_segments_count: 1,
                    checkpoint_min_interval_ms: 0,
                    finality_application_profile_enabled: true,
                    ..Default::default()
                };
                clock.0.fetch_add(25 * 60 * 60 * 1000, Ordering::SeqCst);
                for _ in 0..64 {
                    for vault in [&r, &a] {
                        VaultSyncEngine::new(vault, &store)
                            .with_maintenance_options(anchor_options)
                            .synchronize()?;
                    }
                    if r.finality_head()?.is_some() && a.finality_head()? == r.finality_head()? {
                        break;
                    }
                    clock.0.fetch_add(4 * 60 * 60 * 1000, Ordering::SeqCst);
                }
                assert!(r.finality_head()?.is_some(), "{case}: no anchor");
            }
            let phase = if anchored { "after" } else { "before" };
            let control_path = root.join(format!("{phase}-without-loser"));
            copy_closed_vault(&path, &control_path)?;
            init.stores = vec![open_at(control_path.clone())];
            let member = cipherfs::sync::stores::join_with_recovery_key(
                root.join(format!("member-{phase}")),
                "pw",
                "M",
                &init,
                &recovery,
            )?;
            assert_eq!(
                member.read_file("winner")?,
                b"recovery-approved manager wins"
            );
            if anchored {
                assert_eq!(member.finality_head()?, r.finality_head()?);
            }
            member.write_file("joined", b"admitted after the winning revocation")?;
            let control = DirectoryObjectStore::open(&control_path, ObjectStoreLimits::default())?;
            exchange(&member, &control)?;
            std::fs::write(
                root.join("plaintext/joined"),
                b"admitted after the winning revocation",
            )?;

            let with_loser = root.join(format!("{phase}-with-loser"));
            copy_closed_vault(&control_path, &with_loser)?;
            // Add the same losing originals as sealed objects. The two
            // partitions' mutable tails can share a pathname.
            let disputed = DirectoryObjectStore::open(&with_loser, ObjectStoreLimits::default())?;
            for (seq, original) in &tail {
                let bytes = container::encode(&[original.as_slice()])?;
                let name = ObjectName::segment_container(losing_device, *seq, *seq, &bytes)?;
                disputed.put(&name, &mut bytes.as_slice())?;
            }
            merge_immutable_objects(&losing_path.join("r"), &with_loser.join("r"))?;
            let late = anchored && mutual && rotate;
            if late {
                let late_path = root.join(format!("{phase}-with-late-loser"));
                copy_closed_vault(&with_loser, &late_path)?;
                let late_store =
                    DirectoryObjectStore::open(&late_path, ObjectStoreLimits::default())?;
                let last = tail
                    .iter()
                    .map(|(sequence, _)| *sequence)
                    .max()
                    .ok_or("Fixture has no losing tail")?;
                g.write_file("revoked-tail", b"must never be exported")?;
                exchange(&g, &losing)?;
                let mut appended = 0;
                for (name, original) in g.export_segments_since(&[(losing_device, last)])? {
                    if let ObjectName::Segment { device, seq, .. } = name
                        && device == losing_device
                    {
                        let bytes = container::encode(&[original.as_slice()])?;
                        let name = ObjectName::segment_container(device, seq, seq, &bytes)?;
                        late_store.put(&name, &mut bytes.as_slice())?;
                        appended += 1;
                    }
                }
                assert!(appended > 0);
                exchange(&member, &late_store)?;
                assert!(member.is_member(&r.device_id()?)?);
                assert!(!member.is_member(&losing_device)?);
                assert!(member.is_member(&member.device_id()?)?);
                assert_eq!(
                    member.read_file("joined")?,
                    b"admitted after the winning revocation"
                );
                assert!(member.read_file("revoked-tail").is_err());
            }
            checks.push((
                case,
                phase,
                root.clone(),
                init.clone(),
                member.device_id()?,
                r.device_id()?,
                g.device_id()?,
                r.finality_head()?,
                discarded_epoch,
                late,
            ));
        }
    }
    let mut failures = Vec::new();
    for (case, phase, root, mut init, member, winner, loser, anchor, discarded_epoch, late) in
        checks
    {
        let variants = ["without-loser", "with-loser", "with-late-loser"];
        for variant in &variants[..if late { 3 } else { 2 }] {
            let result = (|| -> TestResult {
                let native_path = root.join(format!("{phase}-native-store-{variant}"));
                let original = root.join(format!("{phase}-{variant}"));
                copy_closed_vault(&original, &native_path)?;
                let recovery = cipherfs::core::RecoveryKey::parse(
                    std::fs::read_to_string(root.join("recovery-key.txt"))?.trim(),
                )?;
                let StoreLocation::Directory { path, .. } = &mut init.stores[0].location else {
                    return Err("fixture expected a directory".into());
                };
                *path = native_path;
                let recovered = cipherfs::sync::stores::join_with_recovery_key(
                    root.join(format!("{phase}-native-{variant}")),
                    "pw",
                    "independent native observer",
                    &init,
                    &recovery,
                )?;
                if !recovered.is_member(&winner)? || recovered.is_member(&loser)? {
                    return Err("The losing original changed the winning revocation".into());
                }
                if recovered.finality_head()? != anchor {
                    return Err("Cold recovery used the wrong anchor".into());
                }
                if !recovered.is_member(&member)? {
                    return Err("M's valid recovery admission was discarded".into());
                }
                assert_eq!(
                    recovered.read_file("joined")?,
                    b"admitted after the winning revocation"
                );
                assert!(recovered.read_file("revoked-tail").is_err());
                if let Some(epoch) = discarded_epoch {
                    assert!(!recovered.has_epoch_key(epoch)?);
                }
                let (_, wire) = recovered
                    .segment(&recovered.device_id()?, 1)?
                    .ok_or("Cold recovery did not sign an introduction")?;
                std::fs::write(root.join(format!("{phase}-intro-{variant}.cfs")), wire)?;
                Ok(())
            })();
            if let Err(error) = result {
                failures.push(format!("{case}/{phase}/{variant}: {error}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

fn merge_immutable_objects(from: &Path, to: &Path) -> TestResult {
    if !from.exists() {
        return Ok(());
    }
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            merge_immutable_objects(&entry.path(), &target)?;
        } else if target.exists() {
            assert!(
                std::fs::read(entry.path())? == std::fs::read(&target)?,
                "immutable fixture collision at {}",
                target.display()
            );
        } else {
            std::fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

#[path = "support/anchor_siblings.rs"]
mod anchor_siblings;
