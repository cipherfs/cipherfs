//! Ordinary authoring does not scan the archived ordinary segments in a bootstrap proof.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#![cfg(feature = "work-metrics")]

use cipherfs::core::vault::PendingDevice;
use cipherfs::core::{Result, Vault, work_metrics::WorkMeasurement};

#[test]
fn source_clock_authoring_work_is_independent_of_archived_proof_length() -> Result<()> {
    let mut observations = Vec::new();
    let mut proof_observations = Vec::new();
    let mut open_observations = Vec::new();
    for count in [8, 64] {
        let root = tempfile::tempdir()?;
        let source = Vault::create(root.path().join("source"), "password")?;
        let mut options = source.write_options()?;
        options.publisher.publish_window_ms = 0;
        source.set_write_options(options)?;
        for index in 0..count {
            source.write_file(&format!("before/{index}"), b"archived source")?;
        }
        let pending = PendingDevice::new("bounded proof author")?;
        let enrollment = source.enroll_device(&pending.request()?)?;
        let peer = pending.complete(
            root.path().join("peer"),
            "password",
            &enrollment,
            cipherfs::core::LogicalArtifactLimits::default(),
        )?;
        // Sparse authority proofs stay at two segments however many ordinary segments precede them.
        assert_eq!(
            peer.export_authority_proof(cipherfs::core::LogicalArtifactLimits::default())?
                .len(),
            2
        );
        let mut options = peer.write_options()?;
        options.publisher.publish_window_ms = 0;
        peer.set_write_options(options)?;
        let measurement = WorkMeasurement::begin()?;
        peer.write_file("after-proof", b"one actual local body")?;
        let work = measurement.finish();
        assert_eq!(peer.read_file("after-proof")?, b"one actual local body");
        assert_eq!(work.non_audit_redb_commit_count(), 1);
        assert_eq!(work.pack_fsync_count, 1);
        peer.fsck(false)?;
        observations.push(work);
        let measurement = WorkMeasurement::begin()?;
        assert_eq!(peer.checkpoint_authority_proof()?.len(), 2);
        proof_observations.push(measurement.finish());
        peer.close()?;
        let measurement = WorkMeasurement::begin()?;
        let reopened = Vault::open(root.path().join("peer"), "password")?;
        let work = measurement.finish();
        assert_eq!(work.non_audit_redb_commit_count(), 0);
        assert_eq!(work.metadata_write_transaction_count, 0);
        open_observations.push(work);
        assert_eq!(reopened.read_file("after-proof")?, b"one actual local body");
    }
    assert_eq!(
        observations[0].metadata_scan_row_read_count,
        observations[1].metadata_scan_row_read_count
    );
    assert_eq!(
        observations[0].metadata_decrypted_row_count,
        observations[1].metadata_decrypted_row_count
    );
    assert_eq!(
        observations[0].metadata_point_lookup_count,
        observations[1].metadata_point_lookup_count
    );
    for work in [&proof_observations, &open_observations] {
        assert_eq!(
            work[0].metadata_scan_row_read_count,
            work[1].metadata_scan_row_read_count
        );
        assert_eq!(
            work[0].metadata_decrypted_row_count,
            work[1].metadata_decrypted_row_count
        );
        assert_eq!(
            work[0].metadata_point_lookup_count,
            work[1].metadata_point_lookup_count
        );
    }
    println!(
        "{}",
        serde_json::json!({"kind":"result","result":{"code":"causal_source_work_observed",
        "measurement_scope":"one real synchronous file write on a newly enrolled peer with 8/64 ordinary proof carriers; setup/read/fsck outside measurement",
        "observations":observations},"trace":{}})
    );
    println!(
        "{}",
        serde_json::json!({"kind":"result","result":{"code":"permission_archive_open_and_proof_work_observed",
        "measurement_scope":"exact permission-only proof read and read-only reopen on a real peer with 8/64 complete bootstrap ordinary sources; setup and body read excluded",
        "proof_observations":proof_observations,"open_observations":open_observations},"trace":{}})
    );
    Ok(())
}
