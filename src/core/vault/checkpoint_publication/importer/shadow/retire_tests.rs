// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;

fn exit_at(vault: Vault, path: &std::path::Path, name: ObjectName, point: &str) -> Result<Vault> {
    vault.close()?;
    let status = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", "core::vault::checkpoint_publication::importer::shadow::tests::checkpoint_shadow_process_exit_child", "--nocapture"])
        .env("CIPHERFS_TEST_SHADOW_PATH", path)
        .env("CIPHERFS_TEST_SHADOW_NAME", name.to_string())
        .env("CIPHERFS_TEST_SHADOW_EXIT", point).status()?;
    assert_eq!(status.code(), Some(73), "{point}");
    Vault::open(path, "pw")
}

#[test]
fn checkpoint_shadow_retirement_recovers_intent_and_root_removal_after_cancel() -> Result<()> {
    const NAME: &str = "core::vault::checkpoint_publication::importer::shadow::retire_tests::checkpoint_shadow_retirement_recovers_intent_and_root_removal_after_cancel";
    if std::env::var("CIPHERFS_SHADOW_RETIRE_CHILD").as_deref() != Ok(NAME) {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env("CIPHERFS_SHADOW_RETIRE_CHILD", NAME)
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
    let (mut vault, name) = super::tests::admitted(root.path())?;
    vault.start_checkpoint_shadow(name, Default::default())?;
    assert!(vault.reclaim_checkpoint_shadow(name).is_err());
    for round in 0..4096 {
        if vault.checkpoint_shadow_step(name)?.originals_merged {
            break;
        }
        assert!(round < 4095);
    }
    for round in 0..4096 {
        if vault
            .checkpoint_materialization_step(name)?
            .causal_sources_ready
        {
            break;
        }
        assert!(round < 4095);
    }
    vault.start_checkpoint_materialization(name)?;
    for round in 0..4096 {
        if vault
            .checkpoint_materialization_step(name)?
            .original_effects_applied
        {
            break;
        }
        assert!(round < 4095);
    }
    {
        let inner = vault.lock_inner()?;
        let row = registered(&inner, name)?;
        let shadow = Shadow::open(root.path(), &inner, name, &row)?;
        let state = shadow.state(&row)?;
        let p = execute::read(&shadow.db.read()?, &state)?.unwrap();
        assert_eq!(p.0.base_savepoint_id, 0);
        let native = shadow
            .db
            .db
            .as_redb()
            .unwrap()
            .begin_write()
            .map_err(db_error)?;
        assert!(
            native
                .list_persistent_savepoints()
                .map_err(db_error)?
                .next()
                .is_none()
        );
        assert!(std::sync::Arc::ptr_eq(&inner.db.db, &shadow.db.db));
    }
    assert!(!vault.checkpoint_activation_step(name)?.published);
    vault.abort_checkpoint_shadow(name)?;
    let cancelled = vault.checkpoint_shadow_progress(name)?;
    vault
        .lock_inner()?
        .commit(vec![crate::core::index::IndexRecord::MemberUpdate {
            name: Some("authority changed after cancellation".into()),
            role: None,
            max_format: None,
            readable_content_schemes: None,
        }])?;
    assert_eq!(vault.checkpoint_shadow_progress(name)?, cancelled);
    vault.fsck(true)?;
    for point in [
        "after-shadow-retirement-intent",
        "after-shadow-retirement-complete",
    ] {
        vault = exit_at(vault, root.path(), name, point)?;
        vault.fsck(true)?;
        assert_eq!(vault.read_file("prefix")?, b"checkpoint prefix");
        assert!(vault.abort_checkpoint_shadow(name)?.cancelled);
    }
    assert!(vault.checkpoint_shadow_progress(name).is_err());
    #[cfg(feature = "work-metrics")]
    let measure = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
    assert!(vault.reclaim_checkpoint_shadow(name)?);
    #[cfg(feature = "work-metrics")]
    assert_eq!(measure.finish().metadata_commit_count, 0);
    let old_generation = cancelled.generation;
    for point in ["after-fence", "after-shadow-ready"] {
        vault.close()?;
        let status = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "core::vault::checkpoint_publication::importer::shadow::tests::checkpoint_shadow_process_exit_child", "--nocapture"])
            .env("CIPHERFS_TEST_SHADOW_PATH", root.path())
            .env("CIPHERFS_TEST_SHADOW_NAME", name.to_string())
            .env("CIPHERFS_TEST_SHADOW_EXIT", point)
            .env("CIPHERFS_TEST_SHADOW_RESTART_GENERATION", old_generation.to_string()).status()?;
        assert_eq!(status.code(), Some(73));
        vault = Vault::open(root.path(), "pw")?;
    }
    let restarted = vault.restart_checkpoint_shadow(name, old_generation, Default::default())?;
    assert!(restarted.generation > old_generation);
    assert_eq!(
        vault.restart_checkpoint_shadow(name, old_generation, Default::default())?,
        restarted
    );
    assert!(
        vault
            .abort_checkpoint_shadow_generation(name, old_generation)
            .is_err()
    );
    assert!(vault.reclaim_checkpoint_shadow(name).is_err());
    assert!(!vault.checkpoint_shadow_progress(name)?.cancelled);
    vault.abort_checkpoint_shadow_generation(name, restarted.generation)?;
    assert!(!vault.reclaim_checkpoint_shadow(name)?);
    assert!(vault.reclaim_checkpoint_shadow(name)?);
    for round in 0..4096 {
        if vault.reclaim_checkpoint_generation(17)? {
            break;
        }
        assert!(round < 4095);
    }
    vault.fsck(true)?;
    // A registration aborted before private initialization needs no file to GC.
    let early = tempfile::tempdir()?;
    let (vault, name) = super::tests::admitted(early.path())?;
    let vault = exit_at(vault, early.path(), name, "after-fence")?;
    vault.abort_checkpoint_shadow(name)?;
    assert!(!vault.reclaim_checkpoint_shadow(name)?);
    assert!(vault.reclaim_checkpoint_shadow(name)?);
    vault.fsck(true)?;
    Ok(())
}
