// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;
use crate::core::storage::{checkpoint_controls as work, pack_slots, policy_order, unpublished};

#[test]
fn checkpoint_materialization_prepares_controls_atomically_with_bounded_reopen_steps() -> Result<()>
{
    const TEST: &str =
        "checkpoint_materialization_prepares_controls_atomically_with_bounded_reopen_steps";
    if std::env::var("CIPHERFS_CONTROL_PREP_CHILD").as_deref() != Ok(TEST) {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                &format!(
                    "core::vault::checkpoint_publication::importer::shadow::control_tests::{TEST}"
                ),
                "--nocapture",
                "--test-threads=1",
            ])
            .env("CIPHERFS_CONTROL_PREP_CHILD", TEST)
            .output()?;
        println!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let (mut vault, name) = super::tests::admitted(root.path())?;
    let policy = crate::core::index::RetentionPolicy {
        grace_ms: (9 as u64) * crate::core::index::retirement::DAY_MS,
        ..Default::default()
    };
    vault.set_retention_policy(policy.clone())?;
    vault.set_retention_policy(crate::core::index::RetentionPolicy {
        grace_ms: (13 as u64) * crate::core::index::retirement::DAY_MS,
        ..Default::default()
    })?;
    vault.write_file(
        "suffix",
        b"real unit, retained own input and pack catalogue",
    )?;
    vault.set_local_only_patterns(&["private".into()])?;
    vault.write_file("private", b"preserved local content")?;
    let unit = vault.content_units("suffix")?[0];
    let ciphertext = vault.get_cached_ciphertext(&unit)?.unwrap();
    let reservation = vault.reserve_pack_slot()?;
    let identity = crate::core::index::PackId::new(
        vault.device_id()?,
        reservation.slot(),
        *blake3::hash(&ciphertext).as_bytes(),
        ciphertext.len() as u64,
    )?;
    let locator = crate::core::index::PackLocator::single(
        ObjectName::pack_slot(identity),
        crate::core::index::UnitEncryption::TEST,
        vec![(unit, 0, ciphertext.len() as u64)],
    );
    let prepared = vault.prepare_pack_slot(
        reservation,
        identity.hash(),
        identity.length_bytes(),
        crate::core::storage::checkpoint_pack::locator_root(identity, &locator)?,
    )?;
    vault.publish_pack_slot(prepared, vec![locator])?;
    let mut cache_keys = Vec::new();
    for (prefix, suffix) in [
        (
            crate::core::storage::policy_candidates::VERSION_PREFIX,
            vec![1; 56],
        ),
        (
            crate::core::storage::policy_candidates::FILE_PREFIX,
            vec![2; 16],
        ),
        (
            crate::core::storage::policy_candidates::DUE_PREFIX,
            vec![3; 32],
        ),
        (work::SETTINGS[3].0, vec![4; 32]),
        (work::SETTINGS[4].0, vec![1; 33]),
    ] {
        let mut key = prefix.to_vec();
        key.extend(suffix);
        cache_keys.push(key);
    }
    cache_keys.extend([
        crate::core::storage::policy_candidates::SWEEP_KEY.to_vec(),
        crate::core::storage::policy_candidates::QUEUE_POSITION_KEY.to_vec(),
    ]);
    {
        let inner = vault.lock_inner()?;
        let tx = inner.db.write()?;
        // Inject the same authenticated opaque values even for candidate keys
        // whose ordinary writer now emits key-only markers.
        let opaque = crate::core::wire::WireValue::encode_wire(&vec![0u8; 17])?;
        for key in &cache_keys {
            let sealed = tx.crypto().seal(Table::Settings.name(), key, &opaque)?;
            tx.put_raw(Table::Settings, key, &sealed)?;
        }
        tx.put_sealed(
            Table::Settings,
            b"control-test-preserved",
            &vec![19u8; 2 * 1024 * 1024],
        )?;
        tx.commit()?;
    }
    vault.flush_pending_records()?;
    let frontier = vault.local_frontier()?;
    vault.start_checkpoint_shadow(name, super::tests::options())?;
    for round in 0..8192 {
        if vault.checkpoint_shadow_step(name)?.originals_merged {
            break;
        }
        assert!(round < 8191);
    }
    for round in 0..8192 {
        if vault
            .checkpoint_materialization_step(name)?
            .causal_sources_ready
        {
            break;
        }
        assert!(round < 8191);
    }
    vault.start_checkpoint_materialization(name)?;
    for round in 0..8192 {
        if vault
            .checkpoint_materialization_step(name)?
            .shared_projection_rows_cleared
        {
            break;
        }
        assert!(round < 8191);
    }
    {
        let inner = vault.lock_inner()?;
        let row = registered(&inner, name)?;
        let shadow = Shadow::open(root.path(), &inner, name, &row)?;
        let old = shadow
            .db
            .read()?
            .range_raw(Table::RetentionPolicies, &[], None, usize::MAX)?;
        assert!(old.len() >= 2);
        // Neither aborting root replacement nor an unfinished admission can leak
        // a half-empty policy view or bypass the ordinary commit guard.
        {
            let tx = shadow.db.write()?;
            work::Progress::fresh(&tx)?;
        }
        assert_eq!(
            shadow
                .db
                .read()?
                .range_raw(Table::RetentionPolicies, &[], None, usize::MAX)?,
            old
        );
        {
            let tx = shadow.db.write()?;
            let guard = policy_order::begin_admission(&tx)?;
            work::Progress::fresh(&tx)?;
            drop(guard);
            assert!(tx.commit().is_err());
        }
        assert_eq!(
            shadow
                .db
                .read()?
                .range_raw(Table::RetentionPolicies, &[], None, usize::MAX)?,
            old
        );
    }
    let mut previous = (0, 0, 0);
    for round in 0..4096 {
        if round % 7 == 0 {
            vault.close()?;
            vault = Vault::open(root.path(), "pw")?;
        }
        #[cfg(feature = "work-metrics")]
        let measure = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        let progress = vault.checkpoint_materialization_step(name)?;
        #[cfg(feature = "work-metrics")]
        {
            let observed = measure.finish();
            assert_eq!(observed.metadata_commit_count, 1);
            assert!(
                observed.metadata_value_read_bytes < 1024 * 1024,
                "{observed:?}"
            );
            assert!(
                observed.metadata_decrypted_bytes < 1024 * 1024,
                "{observed:?}"
            );
        }
        vault.fsck(true)?;
        assert_eq!(vault.local_frontier()?, frontier);
        assert_eq!(vault.read_file("private")?, b"preserved local content");
        assert!(vault.pack_slot_publication(identity)?.is_some());
        let inner = vault.lock_inner()?;
        let row = registered(&inner, name)?;
        let shadow = Shadow::open(root.path(), &inner, name, &row)?;
        let tx = shadow.db.read()?;
        let p = tx
            .get_sealed::<work::Progress>(Table::Settings, work::KEY)?
            .unwrap();
        let counters = (
            p.0.cleared_row_count,
            p.0.visited_own_row_count,
            p.0.visited_pack_slot_count,
        );
        assert!(counters.0 - previous.0 + counters.1 - previous.1 + counters.2 - previous.2 <= 1);
        previous = counters;
        assert_eq!(tx.row_count(Table::RetentionPolicies)?, 0);
        assert_eq!(tx.row_count(Table::RetentionPolicyOrder)?, 0);
        assert!(policy_order::current(&tx)?.is_none());
        assert_eq!(
            tx.get_sealed::<Vec<u8>>(Table::Settings, b"control-test-preserved")?,
            Some(vec![19u8; 2 * 1024 * 1024])
        );
        if progress.phase == CheckpointShadowPhase::PackCataloguesInstalled {
            #[cfg(feature = "work-metrics")]
            let measured = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
            {
                let write = shadow.db.write()?;
                let mut member = crate::core::storage::checkpoint_members::Progress::fresh(
                    &write,
                    &inner.membership,
                )?;
                crate::core::storage::checkpoint_members::step(
                    &write,
                    &inner.membership,
                    &mut member,
                    1,
                    64 * 1024,
                )?;
                assert_eq!(member.0.installed_member_count, 1);
                assert_eq!(write.row_count(Table::Members)?, 1);
                // Successful minimum-budget member projection is rolled back.
            }
            #[cfg(feature = "work-metrics")]
            {
                let observed = measured.finish();
                assert_eq!(observed.metadata_commit_count, 0);
                assert!(
                    observed.metadata_value_read_bytes < 64 * 1024,
                    "{observed:?}"
                );
                assert!(
                    observed.metadata_decrypted_bytes < 64 * 1024,
                    "{observed:?}"
                );
            }
            assert_eq!(shadow.db.read()?.row_count(Table::Members)?, 0);
        }
        if progress.members_projected {
            assert!(p.complete());
            assert!(p.0.deactivated_own_source_count > 0);
            assert_eq!(p.0.deactivated_pack_slot_count, 1);
            assert_eq!(tx.row_count(Table::UnpublishedProtection)?, 0);
            for key in &cache_keys {
                assert!(tx.get_raw(Table::Settings, key)?.is_none());
            }
            assert_eq!(pack_slots::prepared(&tx, reservation)?, Some(prepared));
            assert!(pack_slots::publication(&tx, identity)?.unwrap().3);
            for (key, _) in tx.range_raw(Table::UnpublishedVersions, &[], None, usize::MAX)? {
                if key.len() == 12 {
                    assert!(!unpublished::read_source_state(&tx, &key)?.protected);
                }
            }
            drop(tx);
            drop(shadow);
            drop(inner);
            let mut applied = progress;
            for pass in 0..4096 {
                applied = vault.checkpoint_materialization_step(name)?;
                if applied.original_effects_applied {
                    break;
                }
                assert!(pass < 4095);
            }
            vault.fsck(true)?;
            {
                let inner = vault.lock_inner()?;
                let row = registered(&inner, name)?;
                let shadow = Shadow::open(root.path(), &inner, name, &row)?;
                let tx = shadow.db.read()?;
                assert_eq!(
                    crate::core::index::retirement::policy(&tx)?.grace_ms,
                    13 * crate::core::index::retirement::DAY_MS
                );
                assert!(tx.row_count(Table::Entries)? > 0);
                assert!(crate::core::storage::reference_store::count(&tx)? > 0);
                assert!(tx.row_count(Table::UnpublishedProtection)? > 0);
            }
            assert_eq!(vault.checkpoint_materialization_step(name)?, applied);
            vault.abort_checkpoint_shadow(name)?;
            vault.set_retention_policy(policy)?;
            vault.fsck(true)?;
            return Ok(());
        }
        assert!(round < 4095);
    }
    unreachable!()
}
