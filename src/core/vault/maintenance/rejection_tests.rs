// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;
use crate::core::index::{
    ContentBody, ObjectIdentity, ObjectIdentityKey, RetireReason, RetirementId, SubtreeId,
    VersionBody, VersionRecord,
};
use crate::core::wire::{HashedBytes, WireValue};

struct FixedClock;
impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        2 * r::DAY_MS
    }
}
fn isolated(name: &str) -> Result<bool> {
    if std::env::var("CIPHERFS_REJECTION_DIRECT_CHILD").as_deref() == Ok(name) {
        return Ok(false);
    }
    let out = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            &format!("core::vault::maintenance::rejection_tests::{name}"),
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CIPHERFS_REJECTION_DIRECT_CHILD", name)
        .output()?;
    println!("{}", String::from_utf8_lossy(&out.stdout));
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed; 0 failed"));
    Ok(true)
}
fn small_setup(v: &Vault, count: u64) -> Result<Vec<(RetirementId, VersionId)>> {
    let inner = v.lock_inner()?;
    let tx = inner.db.write()?;
    let identity_key = tx.crypto().object_identity_key().unwrap();
    let mut pairs = Vec::new();
    for n in 1..=count {
        let mut token = [4; 16];
        token[..8].copy_from_slice(&n.to_be_bytes());
        let identity = ObjectIdentity::path_from_token(crate::core::index::EntryKind::File, token);
        let record = VersionRecord::new_with_identity(
            identity_key.file_id(&identity)?,
            vec![],
            format!("small-rejection-{n}"),
            VersionBody::FileTombstone,
            identity,
        )?;
        let own = inner.device_id;
        tx.put_version(&StoredVersion {
            record: record.clone(),
            original_record_body: crate::core::index::encode_record_body(
                &IndexRecord::Version(record.clone()),
                own,
            )?,
            device: own,
            seq: 10000 + n,
            ordinal: 0,
            epoch: inner.genesis_key_epoch,
            time_ms: 0,
        })?;
        tx.put_file_state(
            &record.file,
            &FileState {
                namespace_kind: crate::core::index::NamespaceKind::Path,
                heads: vec![record.id],
                current: record.id,
                path: record.path.clone(),
                deleted: true,
                time_ms: 0,
                directory: false,
            },
        )?;
        let body = crate::core::wire::records::retirement_preimage(
            own,
            0,
            &[record.id],
            RetireReason::Explicit,
        );
        let id = RetirementId(blake3::derive_key(
            crate::core::format::labels::RETIREMENT_ID,
            body.body(),
        ));
        let proposal = r::Retirement {
            id,
            targets: vec![record.id],
            reason: RetireReason::Explicit,
            pending_since_ms: 0,
            grace_ms: (0 as u64) * crate::core::index::retirement::DAY_MS,
            local_drop_margin_ms: crate::core::index::retirement::LOCAL_DROP_MARGIN_MS,
            store_gc_delay_ms: crate::core::index::retirement::STORE_GC_DELAY_MS,
            device: own,
            seq: 20000 + n,
            time_ms: 0,
        };
        crate::core::storage::retirement_work::register(&tx, &proposal)?;
        tx.put_sealed(Table::Retirements, &id.0, &proposal)?;
        pairs.push((id, record.id));
    }
    tx.commit()?;
    Ok(pairs)
}

#[test]
fn rejection_mandatory_slot_faults_reject_before_unbounded_physical_or_paged_copy() -> Result<()> {
    if isolated("rejection_mandatory_slot_faults_reject_before_unbounded_physical_or_paged_copy")? {
        return Ok(());
    }
    struct Raw(Vec<u8>);
    impl WireValue for Raw {
        fn encode_wire(&self) -> Result<Vec<u8>> {
            Ok(self.0.clone())
        }
        fn decode_wire(_: &[u8]) -> Result<Self> {
            Err(Error::Corrupted("Write-only corruption fixture".into()))
        }
    }
    let mut observations = Vec::new();
    for mode in ["paged_owner", "oversized_related"] {
        let root = tempfile::tempdir()?;
        let v =
            Vault::create_with_clock(root.path().join("vault"), "password", Arc::new(FixedClock))?;
        let pairs = small_setup(&v, 1)?;
        let (id, target) = pairs[0];
        {
            let inner = v.lock_inner()?;
            let tx = inner.db.write()?;
            let mut owner = vec![0; 8];
            owner.extend_from_slice(&id.0);
            owner.push(0);
            tx.put_sealed(Table::Settings, b"retirement-proposal-owner/v1", &owner)?;
            let mut key = target.0.to_vec();
            key.extend_from_slice(&id.0);
            if mode == "paged_owner" {
                let mut raw = vec![8, 1];
                prost::encoding::encode_varint((101 << 3) | 2, &mut raw);
                prost::encoding::encode_varint(9 * 1024 * 1024, &mut raw);
                raw.extend_from_slice(&vec![11; 9 * 1024 * 1024]);
                tx.put_sealed(Table::RetireTargets, &key, &Raw(raw))?;
            } else {
                let body = crate::core::wire::records::retirement_preimage(
                    inner.device_id,
                    1,
                    &[target],
                    RetireReason::Explicit,
                );
                let other = RetirementId(blake3::derive_key(
                    crate::core::format::labels::RETIREMENT_ID,
                    body.body(),
                ));
                let proposal = r::Retirement {
                    id: other,
                    targets: vec![target],
                    reason: RetireReason::Explicit,
                    pending_since_ms: 1,
                    grace_ms: (0 as u64) * crate::core::index::retirement::DAY_MS,
                    local_drop_margin_ms: crate::core::index::retirement::LOCAL_DROP_MARGIN_MS,
                    store_gc_delay_ms: crate::core::index::retirement::STORE_GC_DELAY_MS,
                    device: inner.device_id,
                    seq: 20002,
                    time_ms: 1,
                };
                crate::core::storage::retirement_work::register(&tx, &proposal)?;
                tx.put_sealed(Table::Retirements, &other.0, &proposal)?;
                let mut key = target.0.to_vec();
                key.extend_from_slice(&other.0);
                tx.put_raw(Table::RetireTargets, &key, &vec![11; 9 * 1024 * 1024])?;
            }
            tx.commit()?;
        }
        let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        {
            let inner = v.lock_inner()?;
            let tx = inner.db.write()?;
            assert!(
                crate::core::storage::retirement_work::process_due(
                    &tx,
                    inner.device_id,
                    2 * r::DAY_MS
                )
                .is_err()
            );
            tx.commit()?;
        }
        let work = measurement.finish();
        {
            let inner = v.lock_inner()?;
            assert!(inner.db.read()?.retired(&target)?.is_none());
        }
        observations.push(serde_json::json!({"mode":mode,"work":work}));
        v.close()?;
    }
    println!(
        "{}",
        serde_json::json!({"kind":"result","result":{"code":"retirement_target_slot_fault_work_observed","maximum_bytes":8388608,"observations":observations},"trace":{}})
    );
    for o in observations {
        assert!(o["work"]["metadata_value_read_bytes"].as_u64().unwrap() <= 8 * 1024 * 1024);
        assert!(o["work"]["metadata_decrypted_bytes"].as_u64().unwrap() <= 8 * 1024 * 1024);
    }
    Ok(())
}

#[test]
fn rejection_publication_preserves_required_audit_and_native_base_point_union() -> Result<()> {
    if isolated("rejection_publication_preserves_required_audit_and_native_base_point_union")? {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let v = Vault::create_with_clock(root.path().join("vault"), "password", Arc::new(FixedClock))?;
    let pairs = small_setup(&v, 1)?;
    let (id, target) = pairs[0];
    let mut config = crate::core::audit::AuditConfig::default();
    config.mode_overrides.insert(
        crate::core::audit::AuditEntryPoint::Core,
        crate::core::audit::AuditMode::Required,
    );
    v.set_audit_config(config)?;
    let before = {
        let inner = v.lock_inner()?;
        let tx = inner.db.write()?;
        // Seed a retained rejection record to exercise missing/tampered slot detection.
        tx.put_sealed(Table::RetirementRejected, &id.0, &BTreeSet::from([target]))?;
        let raw = tx.get_raw(Table::RetirementRejected, &id.0)?;
        tx.commit()?;
        raw
    };
    v.rebuild_content_references()?;
    {
        let inner = v.lock_inner()?;
        let tx = inner.db.read()?;
        assert_eq!(tx.get_raw(Table::RetirementRejected, &id.0)?, before);
        assert_eq!(r::rejected(&tx, &id)?, BTreeSet::from([target]));
        assert!(tx.retired(&target)?.is_none());
        let mut point = target.0.to_vec();
        point.extend_from_slice(&id.0);
        let raw = tx.get_raw(Table::RetireTargets, &point)?.unwrap();
        drop(tx);
        let tx = inner.db.write()?;
        let mut work = vec![0; 8];
        work.extend_from_slice(&id.0);
        work.push(2);
        work.extend_from_slice(&target.0);
        tx.put_sealed(Table::RetireWork, &work, &0u64)?;
        tx.remove_raw(Table::RetireTargets, &point)?;
        assert!(
            crate::core::storage::retirement_work::process_due(&tx, inner.device_id, 2 * r::DAY_MS)
                .is_err()
        );
        tx.put_raw(Table::RetireTargets, &point, &raw)?;
        let mut bad = raw.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        tx.put_raw(Table::RetireTargets, &point, &bad)?;
        assert!(
            crate::core::storage::retirement_work::process_due(&tx, inner.device_id, 2 * r::DAY_MS)
                .is_err()
        );
        drop(tx);
        assert_eq!(
            inner.db.read()?.get_raw(Table::RetireTargets, &point)?,
            Some(raw)
        );
    }
    v.set_audit_config(crate::core::audit::AuditConfig::default())?;
    v.close()?;
    Ok(())
}
fn original(
    identity_key: &ObjectIdentityKey,
    own: DeviceId,
    epoch: KeyEpoch,
    child_of: Option<VersionId>,
    large: bool,
) -> Result<StoredVersion> {
    let identity = ObjectIdentity::path_from_token(
        crate::core::index::EntryKind::File,
        [if child_of.is_some() { 6 } else { 4 }; 16],
    );
    let record = VersionRecord::new_with_identity(
        identity_key.file_id(&identity)?,
        child_of.into_iter().collect(),
        if child_of.is_some() {
            "rejection-child"
        } else {
            "rejection-target"
        }
        .into(),
        VersionBody::Content(ContentBody {
            size: 0,
            mtime_ns: 0,
            executable: false,
            is_symlink: false,
            subtree: SubtreeId::ROOT,
            units: vec![],
            content_type: "application/octet-stream".into(),
            attributes: vec![],
        }),
        identity,
    )?;
    let mut bytes = record.original_body().body().to_vec();
    if large {
        prost::encoding::encode_varint((101 << 3) | 2, &mut bytes);
        prost::encoding::encode_varint(9 * 1024 * 1024, &mut bytes);
        bytes.extend_from_slice(&vec![11; 9 * 1024 * 1024]);
    }
    let body = HashedBytes::new(bytes);
    let record = VersionRecord::from_original_with_file(
        VersionId(blake3::derive_key(
            crate::core::format::labels::VERSION_ID,
            body.body(),
        )),
        body,
        crate::core::wire::VersionFile::Key(identity_key),
        &crate::core::index::manifest::NoPages,
    )?;
    Ok(StoredVersion {
        original_record_body: crate::core::index::encode_record_body(
            &IndexRecord::Version(record.clone()),
            own,
        )?,
        record,
        device: own,
        seq: 1000,
        ordinal: 0,
        epoch,
        time_ms: 0,
    })
}
fn setup(v: &Vault, mode: &str) -> Result<(RetirementId, VersionId, u64)> {
    let inner = v.lock_inner()?;
    let own = inner.device_id;
    let genesis_epoch = inner.genesis_key_epoch;
    let tx = inner.db.write()?;
    let identity_key = tx.crypto().object_identity_key().unwrap();
    let target = original(identity_key, own, genesis_epoch, None, mode != "child_own")?;
    tx.put_version(&target)?;
    if mode == "current" {
        tx.put_file_state(
            &target.record.file,
            &FileState {
                namespace_kind: crate::core::index::NamespaceKind::Path,
                heads: vec![target.record.id],
                current: target.record.id,
                path: target.record.path.clone(),
                deleted: false,
                time_ms: 0,
                directory: false,
            },
        )?;
    } else {
        let source = if mode == "child_own" {
            let child = original(
                identity_key,
                own,
                genesis_epoch,
                Some(target.record.id),
                true,
            )?;
            tx.put_version(&child)?;
            child
        } else {
            target.clone()
        };
        let segment = Segment {
            causality: Default::default(),
            format: crate::core::wire::LOCAL_MAX_FORMAT,
            vault_id: inner.vault_id,
            device: own,
            seq: 1000,
            prev: None,
            epoch: genesis_epoch,
            time_ms: 0,
            batch: None,
            records: vec![IndexRecord::Version(source.record.clone())],
            record_commits: Vec::new(),
            record_bodies: vec![source.original_record_body.clone()],
        };
        tx.put_plain(Table::Unpublished, &1000u64.to_be_bytes(), &())?;
        tx.put_plain(
            Table::SegVersions,
            &crate::core::storage::metadata_store::segment_key(&own, 1000),
            &vec![source.record.id],
        )?;
        crate::core::storage::unpublished::record_segment(&tx, own, &segment)?;
        crate::core::storage::unpublished::activate(&tx, own, 1000)?;
    }
    let mut targets = Vec::with_capacity(131073);
    for n in 0..131072u64 {
        let mut id = [0; 32];
        id[24..].copy_from_slice(&n.to_be_bytes());
        targets.push(VersionId(id));
    }
    assert!(targets.last().is_some_and(|id| *id < target.record.id));
    let rejected: BTreeSet<_> = targets.iter().copied().collect();
    targets.push(target.record.id);
    let preimage =
        crate::core::wire::records::retirement_preimage(own, 0, &targets, RetireReason::Explicit);
    let id = RetirementId(blake3::derive_key(
        crate::core::format::labels::RETIREMENT_ID,
        preimage.body(),
    ));
    let proposal = r::Retirement {
        id,
        targets,
        reason: RetireReason::Explicit,
        pending_since_ms: 0,
        grace_ms: (0 as u64) * crate::core::index::retirement::DAY_MS,
        local_drop_margin_ms: crate::core::index::retirement::LOCAL_DROP_MARGIN_MS,
        store_gc_delay_ms: crate::core::index::retirement::STORE_GC_DELAY_MS,
        device: own,
        seq: 1001,
        time_ms: 0,
    };
    assert!(proposal.encode_wire()?.len() > 4 * 1024 * 1024);
    assert!(rejected.encode_wire()?.len() > 4 * 1024 * 1024);
    assert!(
        rejected
            .iter()
            .all(|target| proposal.targets.binary_search(target).is_ok())
    );
    crate::core::storage::retirement_work::register(&tx, &proposal)?;
    tx.put_sealed(Table::Retirements, &id.0, &proposal)?;
    let mut due = 0u64.to_be_bytes().to_vec();
    due.extend_from_slice(&id.0);
    tx.put_sealed(Table::RetireDue, &due, &())?;
    tx.put_sealed(Table::RetirementRejected, &id.0, &rejected)?;
    let jobs = tx.range_raw(Table::RetireWork, &[], None, 4)?;
    assert_eq!(jobs.len(), 2);
    for (key, _) in jobs {
        tx.put_sealed(Table::RetireWork, &key, &131072u64)?;
    }
    assert!(crate::core::storage::version_children::is_protected(
        &tx,
        own,
        &target.record.id
    )?);
    assert!(!rejected.contains(&target.record.id));
    assert!(tx.retired(&target.record.id)?.is_none());
    let seq = tx
        .frontier(&own)?
        .ok_or_else(|| Error::Corrupted("Missing own fixture frontier".into()))?
        .seq;
    tx.commit()?;
    Ok((id, target.record.id, seq))
}

#[test]
fn retirement_rejection_publication_bounds_real_controls_and_protection_through_signed_quiescence()
-> Result<()> {
    const NAME: &str = "core::vault::maintenance::rejection_tests::retirement_rejection_publication_bounds_real_controls_and_protection_through_signed_quiescence";
    if std::env::var_os("CIPHERFS_REJECTION_PUBLICATION_CHILD").is_none() {
        let out = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env("CIPHERFS_REJECTION_PUBLICATION_CHILD", "1")
            .output()?;
        println!("{}", String::from_utf8_lossy(&out.stdout));
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed; 0 failed"));
        return Ok(());
    }
    let mut observations = Vec::new();
    for mode in ["current", "own", "child_own"] {
        let root = tempfile::tempdir()?;
        let path = root.path().join("vault");
        let clock: Arc<dyn Clock> = Arc::new(FixedClock);
        let mut v = Vault::create_with_clock(&path, "password", clock.clone())?;
        let (id, target, _after) = setup(&v, mode)?;
        let mut passes = Vec::new();
        for ordinal in 0..64 {
            let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
            v.lock_inner()?.maintain_retirements(false)?;
            let work = measurement.finish();
            let inner = v.lock_inner()?;
            let tx = inner.db.read()?;
            let rejected = r::rejected(&tx, &id)?.contains(&target);
            let complete = tx.range_raw(Table::RetireWork, &[], None, 4)?.is_empty();
            assert!(tx.retired(&target)?.is_none());
            drop(tx);
            drop(inner);
            passes.push(serde_json::json!({"ordinal":ordinal,"work":work,"rejected":rejected,"complete":complete}));
            if complete
                || work.metadata_value_read_bytes > 8 * 1024 * 1024
                || work.metadata_decrypted_bytes > 8 * 1024 * 1024
            {
                break;
            }
            let before = {
                let inner = v.lock_inner()?;
                let tx = inner.db.read()?;
                tx.range_raw(Table::RetireWork, &[], None, 4)?
            };
            v.close()?;
            v = Vault::open_with_clock(&path, "password", clock.clone())?;
            let reopened = {
                let inner = v.lock_inner()?;
                let tx = inner.db.read()?;
                tx.range_raw(Table::RetireWork, &[], None, 4)?
            };
            assert_eq!(
                before, reopened,
                "Opening must not run retirement maintenance"
            );
        }
        observations.push(serde_json::json!({"mode":mode,"passes":passes}));
        v.close()?;
    }
    println!(
        "{}",
        serde_json::json!({"kind":"result","result":{"code":"retirement_rejection_publication_work_observed",
        "maximum_bytes":8388608,"proposal_target_count":131073,"rejected_prefix_count":131072,"observations":observations},"trace":{}})
    );
    for o in observations {
        for p in o["passes"].as_array().unwrap() {
            assert!(
                p["work"]["metadata_value_read_bytes"].as_u64().unwrap() <= 8 * 1024 * 1024,
                "Rejection selection and signed application must stay within bounded writer/read work"
            );
            assert!(p["work"]["metadata_decrypted_bytes"].as_u64().unwrap() <= 8 * 1024 * 1024);
        }
        let last = o["passes"].as_array().unwrap().last().unwrap();
        // Format 1 removed pre-anchor `RetirementOutcome` publication; the
        // protected target stays unretired while bounded maintenance checks remain <= 8 MiB.
        assert_eq!(last["rejected"], false);
    }
    Ok(())
}
