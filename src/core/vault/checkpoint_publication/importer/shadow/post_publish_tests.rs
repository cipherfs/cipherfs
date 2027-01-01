// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;
use crate::core::index::retirement::DAY_MS;
use crate::core::index::{IndexRecord, RetentionPolicy, VersionRecord};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

struct Clock(AtomicU64);
impl crate::core::Clock for Clock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[test]
fn forged_compaction_marker_preserves_logical_vault_contents() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let vault = Vault::create(directory.path(), "pw")?;
    let body = b"a retained content unit";
    vault.write_file("held", body)?;
    vault.flush_pending_records()?;
    let frontier = vault.local_frontier()?;
    let marker = b"checkpoint-local-compaction/v1";
    {
        let inner = vault.lock_inner()?;
        let tx = inner.db.write()?;
        tx.put_raw(Table::CompactionJournal, marker, &[])?;
        tx.commit()?;
    }
    vault.close()?;
    let vault = Vault::open(directory.path(), "pw")?;
    assert_eq!(vault.read_file("held")?, body);
    assert_eq!(vault.local_frontier()?, frontier);
    assert!(
        vault
            .lock_inner()?
            .db
            .read()?
            .get_raw(Table::CompactionJournal, marker)?
            .is_none()
    );
    Ok(())
}

#[test]
#[ignore = "Stage B: native checkpoint retirement maintenance and commit recovery"]
fn checkpoint_maintenance_commits_signed_rejections_and_progress_atomically_after_real_exits()
-> Result<()> {
    const NAME: &str = "core::vault::checkpoint_publication::importer::shadow::post_publish_tests::checkpoint_maintenance_commits_signed_rejections_and_progress_atomically_after_real_exits";
    if std::env::var("CIPHERFS_CHECKPOINT_MAINTENANCE_CHILD").as_deref() != Ok(NAME) {
        let out = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                NAME,
                "--include-ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("CIPHERFS_CHECKPOINT_MAINTENANCE_CHILD", NAME)
            .output()?;
        println!("{}", String::from_utf8_lossy(&out.stdout));
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        return Ok(());
    }
    run_case(true)?;
    run_case(false)
}

fn run_case(protected: bool) -> Result<()> {
    let root = tempfile::tempdir()?;
    let clock = Arc::new(Clock(AtomicU64::new(DAY_MS)));
    let mut vault = Vault::create_with_clock(root.path(), "pw", clock.clone())?;
    vault.set_retention_policy(RetentionPolicy {
        grace_ms: (1 as u64) * crate::core::index::retirement::DAY_MS,
        ..Default::default()
    })?;
    vault.set_write_options(crate::core::VaultWriteOptions {
        chunking: crate::core::chunking::ChunkingStrategy::Fixed {
            chunk_size_bytes: 128,
        },
        ..Default::default()
    })?;
    let mut content = vec![0; 1025 * 128];
    blake3::Hasher::new_derive_key("CipherFS checkpoint maintenance restart fixture")
        .finalize_xof()
        .fill(&mut content);
    vault.write_file("history", &content)?;
    let old = vault.head("history")?.version;
    vault.write_file("history", b"a later shared body")?;
    vault.flush_pending_records()?;
    let own = vault.device_id()?;
    let through = vault
        .local_frontier()?
        .into_iter()
        .find(|r| r.device == own)
        .unwrap()
        .seq;
    vault.mark_published(through)?;
    let proposal = vault.purge_version(&old)?.unwrap();
    // A legitimate unpublished branch gives the historical parent fresh own
    // protection after the proposal. Expiry must sign a rejection, not purge it.
    if protected {
        let mut inner = vault.lock_inner()?;
        let original = inner.db.read()?.version(&old)?.unwrap();
        let branch = VersionRecord::new_with_identity(
            original.record.file,
            vec![old],
            original.record.path,
            original.record.body,
            original.record.identity,
        )?;
        inner.commit(vec![IndexRecord::Version(branch)])?;
    }
    clock.0.store(3 * DAY_MS, Ordering::SeqCst);
    let (publication, claim) = super::super::super::attestation::tests::prepare(&vault)?;
    vault.start_checkpoint_import(claim.name(), claim.bytes(), Default::default())?;
    for round in 0..4096 {
        if vault
            .checkpoint_import_step(
                claim.name(),
                &mut |name| vault.prepared_checkpoint_data(publication, *name).map(Some),
                &mut |_, _| panic!("Endorsed input must not reconstruct"),
            )?
            .verified
        {
            break;
        }
        assert!(round < 4095);
    }
    assert!(vault.checkpoint_maintenance_step(claim.name()).is_err());
    vault.start_checkpoint_shadow(claim.name(), Default::default())?;
    for round in 0..4096 {
        if vault.checkpoint_shadow_step(claim.name())?.originals_merged {
            break;
        }
        assert!(round < 4095);
    }
    for round in 0..4096 {
        if vault
            .checkpoint_materialization_step(claim.name())?
            .causal_sources_ready
        {
            break;
        }
        assert!(round < 4095);
    }
    vault.start_checkpoint_materialization(claim.name())?;
    for round in 0..4096 {
        if vault
            .checkpoint_materialization_step(claim.name())?
            .original_effects_applied
        {
            break;
        }
        assert!(round < 4095);
    }
    assert!(vault.checkpoint_maintenance_step(claim.name()).is_err());
    for round in 0..4096 {
        if vault.checkpoint_activation_step(claim.name())?.published {
            break;
        }
        assert!(round < 4095);
    }
    let initial = vault.checkpoint_maintenance_progress(claim.name())?;
    assert!(!initial.complete);
    let before = vault.local_frontier()?;
    assert_eq!(
        initial.last_local_source,
        before.iter().find(|r| r.device == own).copied()
    );
    vault.fsck(true)?;
    // There must be no dependency on either private database while draining.
    assert!(!vault.reclaim_checkpoint_shadow(claim.name())?);
    assert!(vault.reclaim_checkpoint_shadow(claim.name())?);
    for round in 0..4096 {
        if vault.reclaim_checkpoint_import(claim.name())? {
            break;
        }
        assert!(round < 4095);
    }
    vault.close()?;
    let status = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", "core::vault::checkpoint_publication::importer::shadow::tests::checkpoint_shadow_process_exit_child", "--nocapture"])
        .env("CIPHERFS_TEST_SHADOW_PATH", root.path())
        .env("CIPHERFS_TEST_SHADOW_NAME", claim.name().to_string())
        .env("CIPHERFS_TEST_SHADOW_EXIT", "before-checkpoint-maintenance-commit").status()?;
    assert_eq!(status.code(), Some(73));
    vault = Vault::open_with_clock(root.path(), "pw", clock.clone())?;
    assert_eq!(
        vault.checkpoint_maintenance_progress(claim.name())?,
        initial
    );
    assert_eq!(vault.local_frontier()?, before);
    vault.fsck(true)?;
    let work_rows = |vault: &Vault| -> Result<_> {
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        Ok([
            tx.range_raw(Table::RetireWork, &[], None, usize::MAX)?,
            tx.range_raw(Table::RetireEvaluation, &[], None, usize::MAX)?,
            tx.range_raw(
                Table::Settings,
                b"retirement-",
                Some(b"retirement."),
                usize::MAX,
            )?,
        ])
    };
    let initial_work = work_rows(&vault)?;
    let mut after_first_commit = None;
    // The first exit follows an effect/progress commit. The second can
    // complete the work or observe the receipt if the first already did.
    for point in [
        "after-checkpoint-maintenance-step",
        "after-checkpoint-maintenance-complete",
    ] {
        vault.close()?;
        let status = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "core::vault::checkpoint_publication::importer::shadow::tests::checkpoint_shadow_process_exit_child", "--nocapture"])
            .env("CIPHERFS_TEST_SHADOW_PATH", root.path())
            .env("CIPHERFS_TEST_SHADOW_NAME", claim.name().to_string())
            .env("CIPHERFS_TEST_SHADOW_EXIT", point).status()?;
        assert_eq!(status.code(), Some(73), "{point}");
        vault = Vault::open_with_clock(root.path(), "pw", clock.clone())?;
        vault.fsck(true)?;
        let observed = vault.checkpoint_maintenance_progress(claim.name())?;
        if point == "after-checkpoint-maintenance-step" {
            assert!(observed != initial || work_rows(&vault)? != initial_work);
            after_first_commit = Some(observed);
        } else {
            assert!(observed.complete);
            if let Some(previous) = &after_first_commit
                && previous.complete
            {
                assert_eq!(&observed, previous);
            }
        }
    }
    let done = vault.checkpoint_maintenance_progress(claim.name())?;
    assert!(done.complete);
    assert!(done.evaluation_time_epoch_ms >= initial.evaluation_time_epoch_ms);
    let inner = vault.lock_inner()?;
    let tx = inner.db.read()?;
    assert_eq!(tx.retired(&old)?.is_none(), protected);
    assert_eq!(
        crate::core::index::retirement::rejected(&tx, &proposal)?.contains(&old),
        protected
    );
    let after = tx.frontier(&own)?.unwrap();
    assert_eq!(
        after.seq > before.iter().find(|r| r.device == own).unwrap().seq,
        protected
    );
    assert_eq!(
        done.last_local_source,
        Some(SegmentRef {
            device: own,
            seq: after.seq,
            hash: after.hash,
        }),
    );
    drop(tx);
    drop(inner);
    // Work counters are process-wide. Keep background publication out of the
    // measurement of the completed receipt's no-op path.
    drop(vault.publisher_owner.take());
    vault.write_file(
        "later",
        b"later ordinary work does not reopen an acknowledged checkpoint drain",
    )?;
    #[cfg(feature = "work-metrics")]
    let measure = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
    assert_eq!(vault.checkpoint_maintenance_step(claim.name())?, done);
    #[cfg(feature = "work-metrics")]
    {
        let work = measure.finish();
        assert_eq!(work.metadata_commit_count, 0);
        assert_eq!(work.metadata_scan_row_read_count, 0);
    }
    vault.fsck(true)?;
    Ok(())
}

#[test]
fn checkpoint_maintenance_accepts_cold_enrolled_device_without_own_source() -> Result<()> {
    const NAME: &str = "core::vault::checkpoint_publication::importer::shadow::post_publish_tests::checkpoint_maintenance_accepts_cold_enrolled_device_without_own_source";
    if std::env::var("CIPHERFS_MAINTENANCE_COLD_CHILD").as_deref() != Ok(NAME) {
        let out = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env("CIPHERFS_MAINTENANCE_COLD_CHILD", NAME)
            .output()?;
        println!("{}", String::from_utf8_lossy(&out.stdout));
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let source = Vault::create(root.path().join("source"), "pw")?;
    let pending = crate::core::vault::PendingDevice::new("cold maintenance receiver")?
        .with_role(Role::Partial);
    let bundle = source.enroll_device(&pending.request()?)?;
    let path = root.path().join("receiver");
    let receiver = pending.complete(&path, "pw", &bundle, Default::default())?;
    let own = receiver.device_id()?;
    assert_eq!(receiver.lock_inner()?.own_role(), Role::Partial);
    assert!(receiver.lock_inner()?.db.read()?.frontier(&own)?.is_none());
    source.write_file("cold", b"cold checkpoint body")?;
    let (publication, claim) = super::super::super::attestation::tests::prepare(&source)?;
    receiver.receive_checkpoint_authority_proof(
        &source.checkpoint_authority_proof()?,
        Default::default(),
    )?;
    receiver.start_checkpoint_import(claim.name(), claim.bytes(), Default::default())?;
    for round in 0..4096 {
        if receiver
            .checkpoint_import_step(
                claim.name(),
                &mut |name| {
                    source
                        .prepared_checkpoint_data(publication, *name)
                        .map(Some)
                },
                &mut |_, _| panic!("Endorsed cold source must not reconstruct"),
            )?
            .verified
        {
            break;
        }
        assert!(round < 4095);
    }
    receiver.start_checkpoint_shadow(claim.name(), Default::default())?;
    for round in 0..4096 {
        if receiver
            .checkpoint_shadow_step(claim.name())?
            .originals_merged
        {
            break;
        }
        assert!(round < 4095);
    }
    for round in 0..4096 {
        if receiver
            .checkpoint_materialization_step(claim.name())?
            .causal_sources_ready
        {
            break;
        }
        assert!(round < 4095);
    }
    receiver.start_checkpoint_materialization(claim.name())?;
    for round in 0..4096 {
        if receiver
            .checkpoint_materialization_step(claim.name())?
            .original_effects_applied
        {
            break;
        }
        assert!(round < 4095);
    }
    for round in 0..4096 {
        if receiver.checkpoint_activation_step(claim.name())?.published {
            break;
        }
        assert!(round < 4095);
    }
    let progress = receiver.checkpoint_maintenance_step(claim.name())?;
    assert_eq!(progress.local_device, own);
    assert!(progress.last_local_source.is_none());
    assert!(progress.complete);
    assert!(receiver.lock_inner()?.db.read()?.frontier(&own)?.is_none());
    receiver.fsck(true)?;
    receiver.set_content_source(source.cached_ciphertext_source()?)?;
    assert_eq!(receiver.read_file("cold")?, b"cold checkpoint body");
    receiver.close()?;
    let receiver = Vault::open(&path, "pw")?;
    assert_eq!(
        receiver.checkpoint_maintenance_step(claim.name())?,
        progress
    );
    receiver.fsck(true)?;
    Ok(())
}
