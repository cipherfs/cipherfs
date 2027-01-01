//! CLI Coverage Tests
//!
//! Comprehensive CLI command testing covering all documented features.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod cli_coverage;

// The tests are defined in the cli_coverage module sub-files:
// - vault_management.rs
// - file_operations.rs
// - search_tools.rs
// - version_control.rs
// - sync_remote.rs
// - maintenance.rs
// - daemon_optional.rs

#[test]
fn test_fsck_reports_verified_local_owners_and_ciphertext() {
    let fixture = cli_coverage::TestVault::new().unwrap();
    let vault = cipherfs::core::Vault::open(&fixture.path, &fixture.password).unwrap();
    vault.write_file("checked", b"checked by fsck").unwrap();
    vault.close().unwrap();
    let output = fixture.run(&["fsck", "--verify-data"]).unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["kind"], "result");
    assert_eq!(result["result"]["code"], "fsck_verified");
    assert_eq!(result["result"]["report"]["version_count"], 1);
    assert_eq!(result["result"]["report"]["namespace_entry_count"], 1);
    assert_eq!(result["result"]["report"]["directory_count"], 0);
    assert_eq!(result["result"]["report"]["local_entry_count"], 0);
    assert_eq!(result["result"]["report"]["shared_occurrence_count"], 1);
    assert_eq!(result["result"]["report"]["missing_unit_count"], 0);
    assert!(
        result["result"]["report"]["verified_ciphertext_bytes"]
            .as_u64()
            .unwrap()
            > 0
    );
}

#[test]
fn test_fsck_resumes_reference_repair_in_bounded_steps() {
    let fixture = cli_coverage::TestVault::new().unwrap();
    let vault = cipherfs::core::Vault::open(&fixture.path, &fixture.password).unwrap();
    for index in 0..5 {
        vault
            .write_file(&format!("checked-{index}"), b"resumable")
            .unwrap();
    }
    vault.close().unwrap();
    let mut complete = false;
    for _ in 0..8 {
        let output = fixture
            .run(&[
                "fsck",
                "--repair-references",
                "--max-occurrences-count",
                "2",
            ])
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["result"]["code"], "reference_repair_progress");
        assert!(
            result["result"]["progress"]["step_occurrence_count"]
                .as_u64()
                .unwrap()
                <= 2
        );
        if result["result"]["progress"]["complete"] == true {
            assert_eq!(result["result"]["progress"]["scanned_occurrence_count"], 5);
            complete = true;
            break;
        }
    }
    assert!(complete);
    assert!(
        fixture
            .run(&["fsck", "--verify-data"])
            .unwrap()
            .status
            .success()
    );
}
