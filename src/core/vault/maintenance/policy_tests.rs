// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;
use crate::core::LogicalArtifactLimits;

type RawRows = Vec<(Vec<u8>, Vec<u8>)>;
type PolicySnapshot = (RawRows, RawRows, Option<Vec<u8>>);

struct FixedClock(u64);
impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

#[test]
fn current_policy_rejects_complete_omission_and_same_authority_historical_cohorts() -> Result<()> {
    let name = "current_policy_rejects_complete_omission_and_same_authority_historical_cohorts";
    if std::env::var("CIPHERFS_POLICY_SOURCE_CHILD").as_deref() != Ok(name) {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                &format!("core::vault::maintenance::policy_tests::{name}"),
                "--nocapture",
                "--test-threads=1",
            ])
            .env("CIPHERFS_POLICY_SOURCE_CHILD", name)
            .output()?;
        println!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return Ok(());
    }
    fn snapshot(vault: &Vault) -> Result<PolicySnapshot> {
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        Ok((
            tx.range_raw(Table::RetentionPolicies, &[], None, usize::MAX)?,
            tx.range_raw(Table::RetentionPolicyOrder, &[], None, usize::MAX)?,
            tx.get_raw(
                Table::Settings,
                crate::core::storage::policy_order::WINNER_KEY,
            )?,
        ))
    }
    let directory = tempfile::tempdir()?;
    let mut observations = Vec::new();
    for fault in ["complete_omission", "old_empty", "old_nonempty"] {
        let path = directory.path().join(fault);
        let vault =
            Vault::create_with_clock(&path, "password", Arc::new(FixedClock(2 * r::DAY_MS)))?;
        vault.lock_inner()?.commit(vec![IndexRecord::SyncPosition(
            crate::core::index::SyncPosition::default(),
        )])?;
        let empty = snapshot(&vault)?;
        let policy = |days| RetentionPolicy {
            grace_ms: (days as u64) * crate::core::index::retirement::DAY_MS,
            ..RetentionPolicy::default()
        };
        vault.set_retention_policy(policy(7))?;
        let older = snapshot(&vault)?;
        vault.set_retention_policy(policy(90))?;
        let originals = {
            let inner = vault.lock_inner()?;
            let tx = inner.db.read()?;
            assert_eq!(tx.row_count(Table::AuthorityInputs)?, 4);
            [Table::IndexEvents, Table::Segments, Table::AuthorityInputs]
                .into_iter()
                .map(|table| Ok((table, tx.range_raw(table, &[], None, usize::MAX)?)))
                .collect::<Result<Vec<_>>>()?
        };
        {
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            tx.clear(Table::RetentionPolicies)?;
            tx.clear(Table::RetentionPolicyOrder)?;
            tx.remove_raw(
                Table::Settings,
                crate::core::storage::policy_order::WINNER_KEY,
            )?;
            let restored = match fault {
                "old_empty" => Some(&empty),
                "old_nonempty" => Some(&older),
                _ => None,
            };
            if let Some((sources, slots, winner)) = restored {
                for (key, value) in sources {
                    tx.put_raw(Table::RetentionPolicies, key, value)?;
                }
                for (key, value) in slots {
                    tx.put_raw(Table::RetentionPolicyOrder, key, value)?;
                }
                if let Some(winner) = winner {
                    tx.put_raw(
                        Table::Settings,
                        crate::core::storage::policy_order::WINNER_KEY,
                        winner,
                    )?;
                }
            }
            for (table, rows) in &originals {
                assert_eq!(tx.range_raw(*table, &[], None, usize::MAX)?, *rows);
            }
            tx.commit()?;
        }
        let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        let rejected = vault.retention_policy().is_err();
        let work = measurement.finish();
        vault.close()?;
        export_authority_policy_fixture(&path, &format!("cohort-{fault}-invalid"))?;
        let vault = Vault::open(&path, "password")?;
        let reopened_rejected = vault.retention_policy().is_err();
        {
            let mut inner = vault.lock_inner()?;
            for (table, rows) in &originals {
                assert_eq!(
                    inner.db.read()?.range_raw(*table, &[], None, usize::MAX)?,
                    *rows
                );
            }
            inner.refresh_authority(true)?;
        }
        assert_eq!(vault.retention_policy()?, policy(90));
        vault.close()?;
        export_authority_policy_fixture(&path, &format!("cohort-{fault}-valid"))?;
        let vault = Vault::open(&path, "password")?;
        assert_eq!(vault.retention_policy()?, policy(90));
        observations.push(serde_json::json!({"fault":fault,"admitted_original_event_count":3,"rejected":rejected,"reopened_rejected":reopened_rejected,"work":work}));
    }
    println!(
        "{}",
        serde_json::json!({"kind":"result","result":{"code":"current_policy_original_cohort_replay_observed","observations":observations},"trace":{}})
    );
    for observed in observations {
        assert_eq!(
            observed["rejected"], true,
            "A policy projection cannot erase or replay its authoritative signed source cohort"
        );
        assert_eq!(observed["reopened_rejected"], true);
        assert!(
            observed["work"]["metadata_value_read_bytes"]
                .as_u64()
                .is_some_and(|n| n <= 1024)
        );
        assert!(
            observed["work"]["metadata_decrypted_bytes"]
                .as_u64()
                .is_some_and(|n| n <= 1024)
        );
    }
    Ok(())
}

fn export_authority_policy_fixture(source: &std::path::Path, name: &str) -> Result<()> {
    if let Some(root) = std::env::var_os("CIPHERFS_POLICY_AUTHORITY_FIXTURE_PATH") {
        let path = std::path::PathBuf::from(root).join(name);
        std::fs::create_dir_all(
            path.parent()
                .ok_or_else(|| Error::Corrupted("Invalid policy fixture path".into()))?,
        )?;
        std::fs::create_dir(&path)?;
        std::fs::create_dir(path.join("storage"))?;
        std::fs::copy(source.join("metadata.redb"), path.join("metadata.redb"))?;
    }
    Ok(())
}

#[test]
fn current_policy_certificate_waits_for_complete_signed_admission_and_commit() -> Result<()> {
    fn signed(
        inner: &VaultInner,
        seq: u64,
        prev: Option<[u8; 32]>,
        days: &[u32],
        batch: Option<BatchPart>,
    ) -> Result<(Segment, Vec<u8>)> {
        let records = days
            .iter()
            .map(|days| {
                IndexRecord::RetentionPolicy(RetentionPolicy {
                    grace_ms: (*days as u64) * crate::core::index::retirement::DAY_MS,
                    ..RetentionPolicy::default()
                })
            })
            .collect::<Vec<_>>();
        let record_bodies = records
            .iter()
            .map(|record| crate::core::index::encode_record_body(record, inner.device_id))
            .collect::<Result<Vec<_>>>()?;
        let mut segment = Segment {
            causality: Default::default(),
            format: crate::core::wire::LOCAL_MAX_FORMAT,
            vault_id: inner.vault_id,
            device: inner.device_id,
            seq,
            prev,
            epoch: inner.current_epoch,
            time_ms: seq * r::DAY_MS,
            batch,
            records,
            record_commits: Vec::new(),
            record_bodies,
        };
        crate::core::storage::source_clocks::prepare(&inner.db.read()?, &mut segment)?;
        let key = inner
            .index_keys
            .get(&inner.current_epoch)
            .ok_or_else(|| Error::Corrupted("Missing signed policy fixture key".into()))?;
        let bytes = segment::encode(&segment, &**key, inner.device()?)?;
        assert_eq!(segment::decode(&bytes, &**key)?, segment);
        Ok((segment, bytes))
    }
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("publication");
    let vault = Vault::create_with_clock(&path, "password", Arc::new(FixedClock(2 * r::DAY_MS)))?;
    vault.set_retention_policy(RetentionPolicy {
        grace_ms: (7 as u64) * crate::core::index::retirement::DAY_MS,
        ..RetentionPolicy::default()
    })?;
    {
        let inner = vault.lock_inner()?;
        let original = inner
            .db
            .read()?
            .frontier(&inner.device_id)?
            .ok_or_else(|| Error::Corrupted("Missing policy fixture frontier".into()))?;
        let old_certificate = inner.db.read()?.get_raw(
            Table::Settings,
            crate::core::storage::policy_order::WINNER_KEY,
        )?;
        let (publication, bytes) = signed(
            &inner,
            original.seq + 1,
            Some(original.hash),
            &[11, 90],
            None,
        )?;
        let (prefix_source, prefix_slot) = {
            let tx = inner.db.write()?;
            let mut conflict = crate::core::storage::metadata_store::segment_key(
                &publication.device,
                publication.seq,
            )
            .to_vec();
            conflict.extend_from_slice(&1u32.to_be_bytes());
            conflict.push(9);
            conflict.extend_from_slice(&publication.device.0);
            tx.put_raw(
                Table::AuthorIndex,
                &conflict,
                b"invalid original source hint",
            )?;
            let mut membership = inner.membership.clone();
            assert!(
                apply::accept(
                    &tx,
                    &bytes,
                    &publication,
                    segment::segment_hash(&bytes),
                    &inner.index_keys,
                    &mut membership
                )
                .is_err()
            );
            assert_eq!(
                r::policy(&tx)?.grace_ms,
                11 * crate::core::index::retirement::DAY_MS
            );
            let prefix = crate::core::storage::policy_order::current(&tx)?
                .ok_or_else(|| Error::Corrupted("Missing signed prefix policy".into()))?;
            let source = tx
                .get_raw(
                    Table::RetentionPolicies,
                    &crate::core::storage::metadata_store::segment_key(&prefix.device, prefix.seq),
                )?
                .ok_or_else(|| Error::Corrupted("Missing signed prefix source".into()))?;
            let slot = tx
                .get_raw(
                    Table::RetentionPolicyOrder,
                    &crate::core::storage::policy_order::key(&prefix),
                )?
                .ok_or_else(|| Error::Corrupted("Missing signed prefix slot".into()))?;
            assert_eq!(
                tx.get_raw(
                    Table::Settings,
                    crate::core::storage::policy_order::WINNER_KEY
                )?,
                old_certificate
            );
            assert!(
                tx.commit().is_err(),
                "A handled signed-admission suffix error must not certify or commit its prefix"
            );
            (source, slot)
        };
        assert_eq!(
            r::policy(&inner.db.read()?)?.grace_ms,
            7 * crate::core::index::retirement::DAY_MS
        );
        assert_eq!(
            inner
                .db
                .read()?
                .frontier(&inner.device_id)?
                .map(|value| value.seq),
            Some(original.seq)
        );
        {
            let tx = inner.db.write()?;
            let mut membership = inner.membership.clone();
            apply::accept(
                &tx,
                &bytes,
                &publication,
                segment::segment_hash(&bytes),
                &inner.index_keys,
                &mut membership,
            )?;
            let selected = crate::core::storage::policy_order::current(&tx)?
                .ok_or_else(|| Error::Corrupted("Missing admitted final policy".into()))?;
            tx.put_raw(
                Table::RetentionPolicies,
                &crate::core::storage::metadata_store::segment_key(&selected.device, selected.seq),
                &prefix_source,
            )?;
            tx.put_raw(
                Table::RetentionPolicyOrder,
                &crate::core::storage::policy_order::key(&selected),
                &prefix_slot,
            )?;
            let refused_read = r::policy(&tx).is_err();
            let refused_commit = tx.commit().is_err();
            assert!(
                refused_commit,
                "Finalization must not re-sign a replayed prefix after validating the complete signed publication"
            );
            assert!(
                refused_read,
                "The pending view must remain bound to the validated final publication"
            );
        }
        let tx = inner.db.write()?;
        let mut membership = inner.membership.clone();
        apply::accept(
            &tx,
            &bytes,
            &publication,
            segment::segment_hash(&bytes),
            &inner.index_keys,
            &mut membership,
        )?;
        assert_eq!(
            r::policy(&tx)?.grace_ms,
            90 * crate::core::index::retirement::DAY_MS
        );
        assert_eq!(
            tx.get_raw(
                Table::Settings,
                crate::core::storage::policy_order::WINNER_KEY
            )?,
            old_certificate
        );
        assert_eq!(
            r::policy(&inner.db.read()?)?.grace_ms,
            7 * crate::core::index::retirement::DAY_MS
        );
        tx.commit()?;
        assert_eq!(
            r::policy(&inner.db.read()?)?.grace_ms,
            90 * crate::core::index::retirement::DAY_MS
        );
        let certificate = inner.db.read()?.get_raw(
            Table::Settings,
            crate::core::storage::policy_order::WINNER_KEY,
        )?;
        assert_ne!(certificate, old_certificate);
        {
            let selected = crate::core::storage::policy_order::current(&inner.db.read()?)?
                .ok_or_else(|| Error::Corrupted("Missing final signed policy".into()))?;
            let key =
                crate::core::storage::metadata_store::segment_key(&selected.device, selected.seq);
            let order = crate::core::storage::policy_order::key(&selected);
            let source = inner
                .db
                .read()?
                .get_raw(Table::RetentionPolicies, &key)?
                .ok_or_else(|| Error::Corrupted("Missing final signed source".into()))?;
            let slot = inner
                .db
                .read()?
                .get_raw(Table::RetentionPolicyOrder, &order)?
                .ok_or_else(|| Error::Corrupted("Missing final signed slot".into()))?;
            let tx = inner.db.write()?;
            tx.put_raw(Table::RetentionPolicies, &key, &prefix_source)?;
            tx.put_raw(Table::RetentionPolicyOrder, &order, &prefix_slot)?;
            tx.commit()?;
            let rejected = r::policy(&inner.db.read()?).is_err();
            let tx = inner.db.write()?;
            tx.put_raw(Table::RetentionPolicies, &key, &source)?;
            tx.put_raw(Table::RetentionPolicyOrder, &order, &slot)?;
            tx.commit()?;
            assert!(
                rejected,
                "The final certificate must not authorize an earlier signed policy at the same source position"
            );
        }
        {
            // Existing immutable originals must also pair during legitimate replay.
            let tx = inner.db.write()?;
            let mut conflict = crate::core::storage::metadata_store::segment_key(
                &publication.device,
                publication.seq,
            )
            .to_vec();
            conflict.extend_from_slice(&1u32.to_be_bytes());
            conflict.push(9);
            conflict.extend_from_slice(&publication.device.0);
            tx.put_raw(
                Table::AuthorIndex,
                &conflict,
                b"invalid existing original hint",
            )?;
            let mut effects = apply::AcceptEffects::default();
            assert!(
                apply::apply_records(&tx, &publication, &mut membership, &mut effects).is_err()
            );
            assert_eq!(tx.row_count(Table::AuthorityInputs)?, 5);
            assert_eq!(
                r::policy(&tx)?.grace_ms,
                11 * crate::core::index::retirement::DAY_MS
            );
            assert_eq!(
                tx.get_raw(
                    Table::Settings,
                    crate::core::storage::policy_order::WINNER_KEY
                )?,
                certificate
            );
            assert!(
                tx.commit().is_err(),
                "Unchanged original cardinality cannot authorize a failed replay prefix"
            );
        }
        let tx = inner.db.write()?;
        let mut effects = apply::AcceptEffects::default();
        apply::apply_records(&tx, &publication, &mut membership, &mut effects)?;
        assert_eq!(tx.row_count(Table::AuthorityInputs)?, 5);
        assert_eq!(
            r::policy(&tx)?.grace_ms,
            90 * crate::core::index::retirement::DAY_MS
        );
        tx.commit()?;
        assert_eq!(
            inner.db.read()?.get_raw(
                Table::Settings,
                crate::core::storage::policy_order::WINNER_KEY
            )?,
            certificate
        );
        let (first, first_bytes) = signed(
            &inner,
            publication.seq + 1,
            Some(segment::segment_hash(&bytes)),
            &[11],
            Some(BatchPart { part: 1, of: 2 }),
        )?;
        let tx = inner.db.write()?;
        apply::accept(
            &tx,
            &first_bytes,
            &first,
            segment::segment_hash(&first_bytes),
            &inner.index_keys,
            &mut membership,
        )?;
        assert_eq!(
            r::policy(&tx)?.grace_ms,
            90 * crate::core::index::retirement::DAY_MS
        );
        assert_eq!(
            tx.get_raw(
                Table::Settings,
                crate::core::storage::policy_order::WINNER_KEY
            )?,
            certificate
        );
        tx.commit()?;
        assert_eq!(
            r::policy(&inner.db.read()?)?.grace_ms,
            90 * crate::core::index::retirement::DAY_MS
        );
        let (last, last_bytes) = signed(
            &inner,
            first.seq + 1,
            Some(segment::segment_hash(&first_bytes)),
            &[30],
            Some(BatchPart { part: 2, of: 2 }),
        )?;
        let tx = inner.db.write()?;
        apply::accept(
            &tx,
            &last_bytes,
            &last,
            segment::segment_hash(&last_bytes),
            &inner.index_keys,
            &mut membership,
        )?;
        assert_eq!(
            r::policy(&tx)?.grace_ms,
            30 * crate::core::index::retirement::DAY_MS
        );
        assert_eq!(
            tx.get_raw(
                Table::Settings,
                crate::core::storage::policy_order::WINNER_KEY
            )?,
            certificate
        );
        tx.commit()?;
        assert_eq!(
            r::policy(&inner.db.read()?)?.grace_ms,
            30 * crate::core::index::retirement::DAY_MS
        );
        let mut forged = crate::core::storage::policy_order::current(&inner.db.read()?)?
            .ok_or_else(|| Error::Corrupted("Missing final batch policy".into()))?;
        forged.seq += 1;
        forged.time_ms += r::DAY_MS;
        forged.policy.grace_ms = ((100) as u64) * crate::core::index::retirement::DAY_MS;
        let tx = inner.db.write()?;
        crate::core::storage::policy_order::put(&tx, &forged)?;
        assert_eq!(
            r::policy(&tx)?.grace_ms,
            100 * crate::core::index::retirement::DAY_MS
        );
        assert!(
            tx.commit().is_err(),
            "A native policy value without an admitted original cannot receive a certificate"
        );
        assert_eq!(
            r::policy(&inner.db.read()?)?.grace_ms,
            30 * crate::core::index::retirement::DAY_MS
        );
    }
    vault.close()?;
    let vault = Vault::open(&path, "password")?;
    assert_eq!(
        vault.retention_policy()?.grace_ms,
        30 * crate::core::index::retirement::DAY_MS
    );
    Ok(())
}

#[test]
fn current_policy_rejects_coordinated_old_sources_slots_and_winner_after_signed_revocation()
-> Result<()> {
    fn import_from(source: &Vault, destination: &Vault) -> Result<()> {
        let frontier = destination
            .local_frontier()?
            .into_iter()
            .map(|position| (position.device, position.seq))
            .collect::<Vec<_>>();
        for (_, bytes) in source.export_segments_since(&frontier)? {
            assert_eq!(
                destination.import_segment(&bytes)?,
                crate::core::index::ImportOutcome::Imported
            );
        }
        Ok(())
    }
    fn enroll(issuer: &Vault, path: &std::path::Path, name: &str) -> Result<Vault> {
        let pending = PendingDevice::new(name)?;
        let bundle = issuer.enroll_device(&pending.request()?)?;
        pending.complete(path, "password", &bundle, LogicalArtifactLimits::default())
    }
    let directory = tempfile::tempdir()?;
    let a = Vault::create_with_clock(
        directory.path().join("issuer"),
        "password",
        Arc::new(FixedClock(2 * r::DAY_MS)),
    )?;
    let b = enroll(&a, &directory.path().join("revoked"), "revoked")?;
    let c = enroll(&a, &directory.path().join("survivor"), "survivor")?;
    let observer_path = directory.path().join("observer");
    let d = enroll(&a, &observer_path, "observer")?;
    let policy = |days| RetentionPolicy {
        grace_ms: (days as u64) * crate::core::index::retirement::DAY_MS,
        ..RetentionPolicy::default()
    };
    a.set_retention_policy(policy(7))?;
    import_from(&a, &b)?;
    import_from(&a, &c)?;
    import_from(&a, &d)?;
    b.set_clock(Arc::new(FixedClock(4 * r::DAY_MS)))?;
    d.set_clock(Arc::new(FixedClock(5 * r::DAY_MS)))?;
    b.set_retention_policy(policy(11))?;
    import_from(&b, &d)?;
    assert_eq!(d.retention_policy()?, policy(11));
    let (old_sources, old_slots, old_winner, revoked_source) = {
        let inner = d.lock_inner()?;
        let tx = inner.db.read()?;
        let selected = crate::core::storage::policy_order::current(&tx)?
            .ok_or_else(|| Error::Corrupted("Missing revoked policy fixture".into()))?;
        assert_eq!(selected.device, b.device_id()?);
        assert_eq!(tx.row_count(Table::RetentionPolicies)?, 2);
        (
            tx.range_raw(Table::RetentionPolicies, &[], None, usize::MAX)?,
            tx.range_raw(Table::RetentionPolicyOrder, &[], None, usize::MAX)?,
            tx.get_raw(
                Table::Settings,
                crate::core::storage::policy_order::WINNER_KEY,
            )?
            .ok_or_else(|| Error::Corrupted("Missing old winner fixture".into()))?,
            (selected.device, selected.seq),
        )
    };
    // The issuer has never seen B's publication. Its signed cutoff excludes it.
    a.revoke_device(b.device_id()?)?;
    assert!(
        !a.lock_inner()?
            .membership
            .is_authorized(&revoked_source.0, revoked_source.1)
    );
    import_from(&a, &c)?;
    import_from(&a, &d)?;
    c.set_clock(Arc::new(FixedClock(5 * r::DAY_MS)))?;
    c.set_retention_policy(policy(90))?;
    import_from(&c, &d)?;
    assert_eq!(d.retention_policy()?, policy(90));
    {
        let inner = d.lock_inner()?;
        assert!(
            !inner
                .membership
                .is_authorized(&revoked_source.0, revoked_source.1)
        );
        let tx = inner.db.write()?;
        assert_eq!(tx.row_count(Table::RetentionPolicies)?, 2);
        tx.clear(Table::RetentionPolicies)?;
        tx.clear(Table::RetentionPolicyOrder)?;
        for (key, value) in &old_sources {
            tx.put_raw(Table::RetentionPolicies, key, value)?;
        }
        for (key, value) in &old_slots {
            tx.put_raw(Table::RetentionPolicyOrder, key, value)?;
        }
        tx.put_raw(
            Table::Settings,
            crate::core::storage::policy_order::WINNER_KEY,
            &old_winner,
        )?;
        tx.commit()?;
    }
    assert!(
        d.retention_policy().is_err(),
        "Coordinated equal-cardinality old policy sources, slots and certificate must not revive a revoked publisher"
    );
    d.close()?;
    export_authority_policy_fixture(&observer_path, "invalid")?;
    let d = Vault::open(&observer_path, "password")?;
    assert!(
        d.retention_policy().is_err(),
        "Reopen must derive the expected authority from signed sources, not adopt the replayed certificate"
    );
    {
        let mut inner = d.lock_inner()?;
        assert_eq!(
            inner.db.read()?.get_raw(
                Table::Settings,
                crate::core::storage::policy_order::WINNER_KEY
            )?,
            Some(old_winner)
        );
        inner.refresh_authority(true)?;
    }
    assert_eq!(d.retention_policy()?, policy(90));
    d.close()?;
    export_authority_policy_fixture(&observer_path, "valid")?;
    let d = Vault::open(&observer_path, "password")?;
    assert_eq!(d.retention_policy()?, policy(90));
    Ok(())
}

#[test]
fn current_policy_lookup_bounds_signed_publications_after_real_reopen() -> Result<()> {
    let name = "current_policy_lookup_bounds_signed_publications_after_real_reopen";
    if std::env::var("CIPHERFS_POLICY_LOOKUP_CHILD").as_deref() != Ok(name) {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                &format!("core::vault::maintenance::policy_tests::{name}"),
                "--nocapture",
                "--test-threads=1",
            ])
            .env("CIPHERFS_POLICY_LOOKUP_CHILD", name)
            .output()?;
        println!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let mut observations = Vec::new();
    let mut work = Vec::new();
    for count in [16u32, 128, 1024] {
        let path = directory.path().join(format!("policies-{count}"));
        let vault =
            Vault::create_with_clock(&path, "password", Arc::new(FixedClock(2 * r::DAY_MS)))?;
        let mut expected = RetentionPolicy::default();
        for index in 0..count {
            expected.version_max_age_ms =
                ((1000 + index) as u64) * crate::core::index::retirement::DAY_MS;
            vault.set_retention_policy(expected.clone())?;
        }
        assert_eq!(
            vault
                .lock_inner()?
                .db
                .read()?
                .row_count(Table::RetentionPolicies)?,
            u64::from(count)
        );
        vault.close()?;
        let mut rounds = Vec::new();
        for _ in 0..2 {
            let vault =
                Vault::open_with_clock(&path, "password", Arc::new(FixedClock(2 * r::DAY_MS)))?;
            let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
            let selected = vault.retention_policy()?;
            let counters = measurement.finish();
            assert_eq!(selected, expected);
            vault.close()?;
            rounds.push(counters);
            work.push(counters);
        }
        observations.push(serde_json::json!({"signed_publication_count":count,"rounds":rounds}));
    }
    println!(
        "{}",
        serde_json::json!({"kind":"result","result":{
        "code":"current_retention_policy_lookup_work_observed",
        "measurement_scope":"public current-policy query after real close/reopen with 16/128/1024 signed policy publications at one author time; setup/open excluded",
        "observations":observations
    },"trace":{}})
    );
    for item in &work {
        assert_eq!(item.metadata_scan_row_read_count, 0);
        assert!(item.metadata_decrypted_row_count <= 2);
        assert!(item.metadata_value_read_bytes <= 1024);
        assert!(item.metadata_decrypted_bytes <= 1024);
        assert_eq!(item.metadata_write_transaction_count, 0);
    }
    for pair in work.windows(2) {
        assert_eq!(
            pair[0].metadata_point_lookup_count,
            pair[1].metadata_point_lookup_count
        );
        assert_eq!(
            pair[0].metadata_decrypted_row_count,
            pair[1].metadata_decrypted_row_count
        );
        assert_eq!(
            pair[0].metadata_read_transaction_count,
            pair[1].metadata_read_transaction_count
        );
    }
    Ok(())
}

#[test]
fn current_policy_view_preserves_same_segment_order_and_causal_grace_after_replay() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("author");
    let a = Vault::create_with_clock(&path, "password", Arc::new(FixedClock(2 * r::DAY_MS)))?;
    let pending = PendingDevice::new("policy-reader")?;
    let bundle = a.enroll_device(&pending.request()?)?;
    let peer_path = directory.path().join("peer");
    let b = pending.complete(
        &peer_path,
        "password",
        &bundle,
        LogicalArtifactLimits::default(),
    )?;
    b.set_clock(Arc::new(FixedClock(3 * r::DAY_MS)))?;
    let policy = |days| RetentionPolicy {
        grace_ms: (days as u64) * crate::core::index::retirement::DAY_MS,
        ..RetentionPolicy::default()
    };
    a.lock_inner()?.commit(vec![
        IndexRecord::RetentionPolicy(policy(1)),
        IndexRecord::RetentionPolicy(policy(7)),
    ])?;
    assert_eq!(a.retention_policy()?, policy(7));
    assert_eq!(
        a.lock_inner()?
            .db
            .read()?
            .row_count(Table::RetentionPolicies)?,
        1
    );
    b.set_retention_policy(policy(90))?;
    a.write_file("history", b"old")?;
    let old = a.head("history")?.version;
    a.write_file("history", b"new")?;
    let own = a.device_id()?;
    let own_seq = a
        .flush_pending_records()
        .and_then(|_| a.local_frontier())?
        .into_iter()
        .find(|position| position.device == own)
        .ok_or_else(|| Error::Corrupted("Missing policy fixture frontier".into()))?
        .seq;
    a.mark_published(own_seq)?;
    assert!(a.purge_version(&old)?.is_some());
    let frontier = b
        .local_frontier()?
        .into_iter()
        .map(|position| (position.device, position.seq))
        .collect::<Vec<_>>();
    for (_, bytes) in a.export_segments_since(&frontier)? {
        assert_eq!(
            b.import_segment(&bytes)?,
            crate::core::index::ImportOutcome::Imported
        );
    }
    // Grace starts at the first anchor that confirms the proposal; until one
    // does, neither its start nor its end is known.
    let unconfirmed = b.retirements()?.remove(0);
    assert_eq!(unconfirmed.pending_since_epoch_ms, u64::MAX);
    assert_eq!(unconfirmed.effect_epoch_ms, u64::MAX);
    super::contract_tests::install_test_anchor_hash(&b, &b.local_frontier()?, 3 * r::DAY_MS)?;
    for _ in 0..2 {
        assert_eq!(b.retention_policy()?, policy(90));
        let proposal = b.retirements()?.remove(0);
        assert_eq!(
            proposal.effect_epoch_ms - proposal.pending_since_epoch_ms,
            7 * r::DAY_MS
        );
        b.lock_inner()?.refresh_authority(true)?;
    }
    b.close()?;
    let b = Vault::open_with_clock(&peer_path, "password", Arc::new(FixedClock(3 * r::DAY_MS)))?;
    assert_eq!(b.retention_policy()?, policy(90));
    let proposal = b.retirements()?.remove(0);
    assert_eq!(
        proposal.effect_epoch_ms - proposal.pending_since_epoch_ms,
        7 * r::DAY_MS
    );
    Ok(())
}

#[test]
fn current_policy_order_faults_fail_before_unbounded_copy_and_handled_writer_commit() -> Result<()>
{
    use crate::core::index::retirement::PolicyPublication;
    use crate::core::wire::{WireValue, metadata_generated::LocalRetentionPolicyOrder};
    use prost::Message;
    let name = "current_policy_order_faults_fail_before_unbounded_copy_and_handled_writer_commit";
    if std::env::var("CIPHERFS_POLICY_FAULT_CHILD").as_deref() != Ok(name) {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                &format!("core::vault::maintenance::policy_tests::{name}"),
                "--nocapture",
                "--test-threads=1",
            ])
            .env("CIPHERFS_POLICY_FAULT_CHILD", name)
            .output()?;
        println!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return Ok(());
    }
    struct RawWire(Vec<u8>);
    impl WireValue for RawWire {
        fn encode_wire(&self) -> Result<Vec<u8>> {
            Ok(self.0.clone())
        }
        fn decode_wire(_: &[u8]) -> Result<Self> {
            Err(Error::Corrupted("Write-only fixture wire".into()))
        }
    }
    let mut observations = Vec::new();
    for fault in [
        "missing_slot",
        "missing_source",
        "extra_slot",
        "compensated_missing_winner",
        "bad_key",
        "bad_stamp",
        "bad_digest",
        "tampered_slot",
        "oversized_slot",
        "oversized_source",
        "paged_source",
        "missing_winner",
        "tampered_winner",
        "oversized_winner",
        "old_winner",
    ] {
        let directory = tempfile::tempdir()?;
        let vault = Vault::create_with_clock(
            directory.path().join("fault"),
            "password",
            Arc::new(FixedClock(2 * r::DAY_MS)),
        )?;
        let mut old_winner = None;
        for days in [1, 2] {
            vault.set_retention_policy(RetentionPolicy {
                grace_ms: (days as u64) * crate::core::index::retirement::DAY_MS,
                ..RetentionPolicy::default()
            })?;
            if days == 1 {
                old_winner = vault.lock_inner()?.db.read()?.get_raw(
                    Table::Settings,
                    crate::core::storage::policy_order::WINNER_KEY,
                )?;
            }
        }
        let candidate = {
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            let publication = crate::core::storage::policy_order::current(&tx)?
                .ok_or_else(|| Error::Corrupted("Missing fixture policy".into()))?;
            let source = crate::core::storage::metadata_store::segment_key(
                &publication.device,
                publication.seq,
            );
            let order = crate::core::storage::policy_order::key(&publication);
            let sealed = tx
                .get_raw(Table::RetentionPolicyOrder, &order)?
                .ok_or_else(|| Error::Corrupted("Missing fixture ordering slot".into()))?;
            match fault {
                "missing_slot" => tx.remove_raw(Table::RetentionPolicyOrder, &order)?,
                "missing_source" => tx.remove_raw(Table::RetentionPolicies, &source)?,
                "extra_slot" => tx.put_raw(Table::RetentionPolicyOrder, &[255; 48], &sealed)?,
                "compensated_missing_winner" => {
                    tx.remove_raw(Table::RetentionPolicyOrder, &order)?;
                    tx.put_raw(Table::RetentionPolicyOrder, &[255; 48], &sealed)?;
                }
                "bad_key" => {
                    tx.remove_raw(Table::RetentionPolicyOrder, &order)?;
                    tx.put_raw(Table::RetentionPolicyOrder, &order[..47], &sealed)?;
                }
                "bad_stamp" => {
                    tx.remove_raw(Table::RetentionPolicyOrder, &order)?;
                    let mut wrong = order;
                    wrong[0] = 0;
                    let digest = blake3::hash(&publication.encode_wire()?);
                    let slot = LocalRetentionPolicyOrder {
                        publication_hash: digest.as_bytes().to_vec(),
                    };
                    let frame = tx.crypto().seal(
                        Table::RetentionPolicyOrder.name(),
                        &wrong,
                        &slot.encode_to_vec(),
                    )?;
                    tx.put_raw(Table::RetentionPolicyOrder, &wrong, &frame)?;
                }
                "bad_digest" => {
                    let slot = LocalRetentionPolicyOrder {
                        publication_hash: vec![0; 32],
                    };
                    let frame = tx.crypto().seal(
                        Table::RetentionPolicyOrder.name(),
                        &order,
                        &slot.encode_to_vec(),
                    )?;
                    tx.put_raw(Table::RetentionPolicyOrder, &order, &frame)?;
                }
                "tampered_slot" => {
                    let mut frame = sealed;
                    let last = frame
                        .last_mut()
                        .ok_or_else(|| Error::Corrupted("Empty fixture slot".into()))?;
                    *last ^= 1;
                    tx.put_raw(Table::RetentionPolicyOrder, &order, &frame)?;
                }
                "oversized_slot" => tx.put_raw(
                    Table::RetentionPolicyOrder,
                    &order,
                    &vec![0; 9 * 1024 * 1024],
                )?,
                "oversized_source" => {
                    tx.put_raw(Table::RetentionPolicies, &source, &vec![0; 9 * 1024 * 1024])?
                }
                "paged_source" => {
                    let mut body = publication.encode_wire()?;
                    prost::encoding::encode_key(
                        99,
                        prost::encoding::WireType::LengthDelimited,
                        &mut body,
                    );
                    prost::encoding::encode_varint(9 * 1024 * 1024, &mut body);
                    body.resize(body.len() + 9 * 1024 * 1024, 0);
                    tx.put_sealed(Table::RetentionPolicies, &source, &RawWire(body))?;
                }
                "missing_winner" => tx.remove_raw(
                    Table::Settings,
                    crate::core::storage::policy_order::WINNER_KEY,
                )?,
                "tampered_winner" => {
                    let mut raw = tx
                        .get_raw(
                            Table::Settings,
                            crate::core::storage::policy_order::WINNER_KEY,
                        )?
                        .ok_or_else(|| Error::Corrupted("Missing fixture winner".into()))?;
                    let last = raw
                        .last_mut()
                        .ok_or_else(|| Error::Corrupted("Empty fixture winner".into()))?;
                    *last ^= 1;
                    tx.put_raw(
                        Table::Settings,
                        crate::core::storage::policy_order::WINNER_KEY,
                        &raw,
                    )?;
                }
                "oversized_winner" => tx.put_raw(
                    Table::Settings,
                    crate::core::storage::policy_order::WINNER_KEY,
                    &vec![0; 9 * 1024 * 1024],
                )?,
                "old_winner" => tx.put_raw(
                    Table::Settings,
                    crate::core::storage::policy_order::WINNER_KEY,
                    old_winner
                        .as_ref()
                        .ok_or_else(|| Error::Corrupted("Missing prior fixture winner".into()))?,
                )?,
                _ => return Err(Error::Corrupted("Unknown policy fault fixture".into())),
            }
            let candidate = PolicyPublication {
                seq: publication.seq + 1,
                ..publication
            };
            tx.commit()?;
            candidate
        };
        let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        let result = vault.retention_policy();
        let work = measurement.finish();
        assert!(result.is_err(), "{fault}");
        assert!(work.metadata_value_read_bytes <= 1024, "{fault}: {work:?}");
        assert!(work.metadata_decrypted_bytes <= 1024, "{fault}: {work:?}");
        {
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            let counts = (
                tx.row_count(Table::RetentionPolicies)?,
                tx.row_count(Table::RetentionPolicyOrder)?,
            );
            assert!(
                crate::core::storage::policy_order::put(&tx, &candidate).is_err(),
                "{fault}"
            );
            assert_eq!(
                counts,
                (
                    tx.row_count(Table::RetentionPolicies)?,
                    tx.row_count(Table::RetentionPolicyOrder)?
                )
            );
            let key =
                crate::core::storage::metadata_store::segment_key(&candidate.device, candidate.seq);
            assert!(tx.get_raw(Table::RetentionPolicies, &key)?.is_none());
            assert!(
                tx.get_raw(
                    Table::RetentionPolicyOrder,
                    &crate::core::storage::policy_order::key(&candidate)
                )?
                .is_none()
            );
            tx.commit()?;
        }
        observations.push(serde_json::json!({"fault":fault,"work":work}));
    }
    println!(
        "{}",
        serde_json::json!({"kind":"result","result":{
        "code":"current_retention_policy_fault_work_observed","maximum_bytes":1024,"observations":observations
    },"trace":{}})
    );
    Ok(())
}

#[test]
fn current_policy_order_source_and_slot_abort_together_and_reject_stamp_replacement() -> Result<()>
{
    let directory = tempfile::tempdir()?;
    let vault = Vault::create_with_clock(
        directory.path().join("abort"),
        "password",
        Arc::new(FixedClock(2 * r::DAY_MS)),
    )?;
    let old = RetentionPolicy {
        grace_ms: (7 as u64) * crate::core::index::retirement::DAY_MS,
        ..RetentionPolicy::default()
    };
    vault.set_retention_policy(old.clone())?;
    let inner = vault.lock_inner()?;
    let original = crate::core::storage::policy_order::current(&inner.db.read()?)?
        .ok_or_else(|| Error::Corrupted("Missing abort fixture policy".into()))?;
    {
        let tx = inner.db.write()?;
        let mut new = original.clone();
        new.seq += 1;
        new.policy.grace_ms = ((90) as u64) * crate::core::index::retirement::DAY_MS;
        crate::core::storage::policy_order::put(&tx, &new)?;
        assert_eq!(r::policy(&tx)?, new.policy);
        assert_eq!(tx.row_count(Table::RetentionPolicies)?, 2);
        assert_eq!(tx.row_count(Table::RetentionPolicyOrder)?, 2);
        assert_eq!(r::policy(&inner.db.read()?)?, old);
    }
    assert_eq!(r::policy(&inner.db.read()?)?, old);
    let tx = inner.db.write()?;
    let mut changed = original;
    changed.time_ms += 1;
    assert!(crate::core::storage::policy_order::put(&tx, &changed).is_err());
    tx.commit()?;
    assert_eq!(r::policy(&inner.db.read()?)?, old);
    assert_eq!(inner.db.read()?.row_count(Table::RetentionPolicyOrder)?, 1);
    Ok(())
}

#[test]
fn current_policy_survives_signed_member_attribute_updates_and_real_reopen() -> Result<()> {
    fn import_from(source: &Vault, destination: &Vault) -> Result<()> {
        let frontier = destination
            .local_frontier()?
            .into_iter()
            .map(|position| (position.device, position.seq))
            .collect::<Vec<_>>();
        for (_, bytes) in source.export_segments_since(&frontier)? {
            assert_eq!(
                destination.import_segment(&bytes)?,
                crate::core::index::ImportOutcome::Imported
            );
        }
        Ok(())
    }
    let directory = tempfile::tempdir()?;
    let author_path = directory.path().join("author");
    let peer_path = directory.path().join("peer");
    let a = Vault::create(&author_path, "password")?;
    let pending = PendingDevice::new("policy peer")?;
    let bundle = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(
        &peer_path,
        "password",
        &bundle,
        LogicalArtifactLimits::default(),
    )?;
    let expected = RetentionPolicy {
        grace_ms: (7 as u64) * crate::core::index::retirement::DAY_MS,
        ..RetentionPolicy::default()
    };
    a.set_retention_policy(expected.clone())?;
    import_from(&a, &b)?;
    a.set_role(crate::core::index::Role::Partial)?;
    a.lock_inner()?.commit(vec![IndexRecord::MemberUpdate {
        name: Some("renamed policy author".into()),
        role: None,
        max_format: Some(1),
        readable_content_schemes: None,
    }])?;
    import_from(&a, &b)?;
    assert_eq!(a.retention_policy()?, expected);
    assert_eq!(b.retention_policy()?, expected);
    a.close()?;
    b.close()?;
    export_authority_policy_fixture(&author_path, "member-update-author")?;
    export_authority_policy_fixture(&peer_path, "member-update-peer")?;
    let a = Vault::open(&author_path, "password")?;
    let b = Vault::open(&peer_path, "password")?;
    assert_eq!(
        a.retention_policy()?,
        expected,
        "Signed presentation/capability updates must not invalidate policy authority on reopen"
    );
    assert_eq!(b.retention_policy()?, expected);
    a.lock_inner()?.refresh_authority(true)?;
    b.lock_inner()?.refresh_authority(true)?;
    assert_eq!(a.retention_policy()?, expected);
    assert_eq!(b.retention_policy()?, expected);
    let pending = PendingDevice::new("post-update proof")?;
    let bundle = a.enroll_device(&pending.request()?)?;
    let fresh_path = directory.path().join("fresh");
    let fresh = pending.complete(
        &fresh_path,
        "password",
        &bundle,
        LogicalArtifactLimits::default(),
    )?;
    import_from(&a, &fresh)?;
    assert_eq!(fresh.retention_policy()?, expected);
    fresh.close()?;
    export_authority_policy_fixture(&fresh_path, "member-update-proof")?;
    let fresh = Vault::open(&fresh_path, "password")?;
    assert_eq!(fresh.retention_policy()?, expected);
    Ok(())
}
