// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;
use crate::core::index::{FileId, IndexRecord, VersionBody, VersionRecord};

#[test]
#[ignore = "Stage B: native checkpoint late-parent child-count activation"]
fn checkpoint_late_parent_counts_stream_before_retention_and_recover_real_exit() -> Result<()> {
    const NAME: &str = "core::vault::checkpoint_publication::importer::shadow::child_count_tests::checkpoint_late_parent_counts_stream_before_retention_and_recover_real_exit";
    if std::env::var("CIPHERFS_CHECKPOINT_CHILD_COUNT").as_deref() != Ok(NAME) {
        let out = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                NAME,
                "--include-ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("CIPHERFS_CHECKPOINT_CHILD_COUNT", NAME)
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
    let mut vault = Vault::create(root.path(), "pw")?;
    vault.write_file("prefix", b"successful main receipt")?;
    let file = FileId([0x3a; 16]);
    let parent = VersionRecord::new(
        file,
        vec![],
        "late-parent".into(),
        VersionBody::FileTombstone,
    )?;
    let mut records = Vec::new();
    for ordinal in 0..53 {
        records.push(IndexRecord::Version(VersionRecord::new(
            file,
            vec![parent.id],
            format!("late-child-{ordinal}"),
            VersionBody::FileTombstone,
        )?));
    }
    records.push(IndexRecord::Version(parent.clone()));
    vault.lock_inner()?.commit(records)?;
    let expected = vault.lock_inner()?.db.read()?.file_state(&file)?.unwrap();
    assert_eq!(expected.heads.len(), 53);
    assert!(!expected.heads.contains(&parent.id));
    let (publication, claim) = super::super::super::attestation::tests::prepare(&vault)?;
    let name = claim.name();
    vault.start_checkpoint_import(name, claim.bytes(), Default::default())?;
    for round in 0..4096 {
        if vault
            .checkpoint_import_step(
                name,
                &mut |name| vault.prepared_checkpoint_data(publication, *name).map(Some),
                &mut |_, _| panic!("Approved input must not reconstruct"),
            )?
            .verified
        {
            break;
        }
        assert!(round < 4095);
    }
    vault.start_checkpoint_shadow(
        name,
        CheckpointShadowOptions {
            step_max_count: 1,
            step_max_bytes: 64 * 1024,
            ..Default::default()
        },
    )?;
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
    let frontier = vault.local_frontier()?;
    vault.close()?;
    let status = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", "core::vault::checkpoint_publication::importer::shadow::tests::checkpoint_shadow_process_exit_child", "--nocapture"])
        .env("CIPHERFS_TEST_SHADOW_PATH", root.path())
        .env("CIPHERFS_TEST_SHADOW_NAME", name.to_string())
        .env("CIPHERFS_TEST_SHADOW_EXIT", "after-parent-children-count").status()?;
    assert_eq!(status.code(), Some(73));
    vault = Vault::open(root.path(), "pw")?;
    vault.fsck(true)?;
    assert_eq!(vault.local_frontier()?, frontier);
    assert_eq!(vault.read_file("prefix")?, b"successful main receipt");
    let mut partial = 0;
    let mut reopened = false;
    #[cfg(feature = "work-metrics")]
    let mut counting_step = true;
    #[cfg(feature = "work-metrics")]
    let mut maximum_scan_count = 0;
    for round in 0..16384 {
        #[cfg(feature = "work-metrics")]
        let measure = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        let progress = vault.checkpoint_materialization_step(name)?;
        #[cfg(feature = "work-metrics")]
        {
            let work = measure.finish();
            if counting_step {
                assert!(work.metadata_scan_row_read_count <= 32, "{work:?}");
                maximum_scan_count = maximum_scan_count.max(work.metadata_scan_row_read_count);
            }
        }
        // The iteration after the terminal count applies the original; its
        // remaining parent/head work is deliberately a separate requirement.
        #[cfg(feature = "work-metrics")]
        {
            counting_step = false;
        }
        {
            let inner = vault.lock_inner()?;
            let row = registered(&inner, name)?;
            let shadow = Shadow::open(root.path(), &inner, name, &row)?;
            let read = shadow.db.read()?;
            let state = shadow.state(&row)?;
            if let Some(p) = execute::read(&read, &state)? {
                if let Some(count) = p.0.child_count.filter(|c| c.version_id == parent.id.0) {
                    assert!(
                        crate::core::storage::entry_store::location(&read, &parent.id)?.is_none()
                    );
                    assert!(count.processed_child_count <= 53);
                    partial += 1;
                    #[cfg(feature = "work-metrics")]
                    {
                        counting_step = !count.complete;
                    }
                }
            }
        }
        if partial == 17 && !reopened {
            vault.fsck(true)?;
            vault.close()?;
            vault = Vault::open(root.path(), "pw")?;
            reopened = true;
        }
        if progress.original_effects_applied {
            break;
        }
        assert!(round < 16383);
    }
    assert!(partial >= 53 && reopened);
    #[cfg(feature = "work-metrics")]
    println!("late_parent partial_steps={partial} maximum_scan_count={maximum_scan_count}");
    vault.fsck(true)?;
    {
        let inner = vault.lock_inner()?;
        let row = registered(&inner, name)?;
        let shadow = Shadow::open(root.path(), &inner, name, &row)?;
        let read = shadow.db.read()?;
        let p = execute::read(&read, &shadow.state(&row)?)?.unwrap();
        assert!(p.0.child_count.is_none());
        let location: pb::LocalVersionLocation =
            read.get_sealed(Table::VersionIndex, &parent.id.0)?.unwrap();
        assert_eq!(location.children_count, 53);
    }
    for round in 0..8192 {
        if vault.checkpoint_activation_step(name)?.published {
            break;
        }
        assert!(round < 8191);
    }
    vault.close()?;
    let vault = Vault::open(root.path(), "pw")?;
    let actual = vault.lock_inner()?.db.read()?.file_state(&file)?.unwrap();
    assert_eq!(
        (
            actual.heads,
            actual.current,
            actual.path,
            actual.deleted,
            actual.time_ms,
            actual.directory
        ),
        (
            expected.heads,
            expected.current,
            expected.path,
            expected.deleted,
            expected.time_ms,
            expected.directory
        )
    );
    assert_eq!(vault.read_file("prefix")?, b"successful main receipt");
    vault.fsck(true)?;
    Ok(())
}
