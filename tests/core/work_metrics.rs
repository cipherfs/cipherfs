//! Exercise real storage boundaries rather than estimating work from fixture size.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#![cfg(feature = "work-metrics")]

use cipherfs::core::{
    Vault,
    audit::{AuditEntryPoint, AuditMode},
    work_metrics::WorkMeasurement,
};

#[test]
fn work_measurement_covers_commits_rows_decryption_and_scope_reset() -> cipherfs::core::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("vault");
    let vault = Vault::create(&path, "measurement-password")?;
    let measurement = WorkMeasurement::begin()?;
    assert!(WorkMeasurement::begin().is_err());
    vault.write_file("item", b"a single authenticated unit")?;
    let write = measurement.finish();
    assert!(write.redb_commit_count() >= 1);
    assert!(write.pack_fsync_count >= 1);
    assert!(write.metadata_point_lookup_count >= 1);
    assert!(write.metadata_decrypted_row_count >= 1);
    assert_eq!(vault.read_file("item")?, b"a single authenticated unit");
    let measurement = WorkMeasurement::begin()?;
    assert_eq!(vault.flush_pending_records()?, 1);
    assert_eq!(vault.flush_pending_records()?, 0);
    let seals = measurement.finish();
    assert_eq!(seals.segment_seal_wait, 1);
    assert_eq!(seals.segment_seal_round, 0);
    assert_eq!(seals.segment_seal_commit, 0);
    vault.write_file(
        "exported",
        b"an explicit signed export waits for publication",
    )?;
    let measurement = WorkMeasurement::begin()?;
    vault.export_segments_since(&[])?;
    vault.export_segments_since(&[])?;
    let exported = measurement.finish();
    assert_eq!(exported.segment_seal_wait, 1);
    assert_eq!(exported.segment_seal_round, 0);
    assert_eq!(exported.segment_seal_commit, 0);
    drop(vault);

    let measurement = WorkMeasurement::begin()?;
    let vault = Vault::open(&path, "measurement-password")?;
    let opened = measurement.finish();
    assert!(opened.rows_read_count() >= 1);
    assert!(opened.schema_row_read_count >= 1);
    assert!(opened.metadata_decrypted_row_count >= 1);
    assert_eq!(vault.read_file("item")?, b"a single authenticated unit");

    let empty = WorkMeasurement::begin()?.finish();
    assert_eq!(empty, Default::default());

    let mut config = vault.audit_config()?;
    config
        .mode_overrides
        .insert(AuditEntryPoint::Core, AuditMode::Required);
    vault.set_audit_config(config)?;
    vault.flush_audit()?;
    let measurement = WorkMeasurement::begin()?;
    vault.write_file("required-item", b"required audit lifecycle")?;
    vault.flush_audit()?;
    vault.close()?;
    // Closing joins the auxiliary writer before the process-wide snapshot.
    let required = measurement.finish();
    assert!(
        required.audit_commit_count >= 2,
        "Required audit auxiliary commits were not observed: {required:?}"
    );
    assert!(required.audit_write_transaction_count >= required.audit_commit_count);
    assert!(required.audit_spool_fsync_count >= 1);
    if cfg!(unix) {
        assert!(required.audit_directory_fsync_count >= 1);
    } else {
        assert_eq!(required.audit_directory_fsync_count, 0);
    }
    assert!(required.non_audit_redb_commit_count() >= 1);
    assert_eq!(
        required.redb_commit_count(),
        required.non_audit_redb_commit_count() + required.audit_commit_count
    );
    let reopened = Vault::open(&path, "measurement-password")?;
    assert_eq!(
        reopened.read_file("required-item")?,
        b"required audit lifecycle"
    );
    assert!(!reopened.pending_audit_objects(128)?.is_empty());
    reopened.close()?;
    println!(
        "{}",
        serde_json::json!({"kind":"result","result":{"code":"required_audit_lifecycle_observed",
            "work":required,"redb_commit_count":required.redb_commit_count(),
            "non_audit_redb_commit_count":required.non_audit_redb_commit_count(),
            "measurement_scope":"required write, explicit audit flush and owner close; not per-write overhead acceptance"},"trace":{}})
    );
    Ok(())
}
