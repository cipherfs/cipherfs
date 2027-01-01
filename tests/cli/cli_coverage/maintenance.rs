//! Test Suite 06: Maintenance Commands
//!
//! Tests vault integrity checking; retirement and space reclamation arrive later.

use super::{TestVault, assert_output_contains, assert_success};

// ============================================================================
// Test: cipherfs maintenance check - Vault integrity check
// ============================================================================

#[test]
fn test_maintenance_check_quick() {
    let vault = TestVault::new().unwrap();

    let output = vault.run(&["maintenance", "check"]).unwrap();

    assert_success(&output).unwrap();
    assert_output_contains(&output, "Checking vault integrity").unwrap();
}

#[test]
fn test_maintenance_check_deep() {
    let vault = TestVault::new().unwrap();

    let output = vault.run(&["maintenance", "check", "--deep"]).unwrap();

    assert_success(&output).unwrap();
}

// ============================================================================
// Test: Maintenance operations on vault with data
// ============================================================================

#[test]
fn test_maintenance_operations_with_data() {
    let vault = TestVault::new().unwrap();

    // Populate vault with data
    for i in 1..=10 {
        let _ = vault.run(&[
            "write",
            "--path",
            &format!("/data/file{:03}.txt", i),
            "--content",
            &format!("Data content {}", i),
        ]);
    }

    let check_output = vault.run(&["maintenance", "check"]).unwrap();
    assert_success(&check_output).unwrap();
}

#[test]
fn nonexistent_maintenance_commands_fail_parsing() {
    let vault = TestVault::new().unwrap();
    for command in ["schedule", "optimize", "gc", "stats", "delete-stats"] {
        let output = vault.run(&["maintenance", command]).unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn management_policy_defaults_updates_and_validation_persist() {
    let vault = TestVault::new().unwrap();
    let read = || {
        let output = vault.run(&["policy", "show"]).unwrap();
        assert_success(&output).unwrap();
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    assert_eq!(read()["key_epoch_rotation_ms"], 0);
    assert_eq!(read()["recovery_notice_ms"], 7 * cipherfs::core::DAY_MS);
    assert_success(
        &vault
            .run(&["policy", "set", "key-epoch-rotation-days", "90"])
            .unwrap(),
    )
    .unwrap();
    assert_eq!(read()["key_epoch_rotation_ms"], 90 * cipherfs::core::DAY_MS);
    assert_success(
        &vault
            .run(&["policy", "set", "recovery-notice-days", "14"])
            .unwrap(),
    )
    .unwrap();
    assert_eq!(read()["recovery_notice_ms"], 14 * cipherfs::core::DAY_MS);
    assert!(
        !vault
            .run(&["policy", "set", "recovery-notice-days", "0"])
            .unwrap()
            .status
            .success()
    );
    assert_eq!(read()["recovery_notice_ms"], 14 * cipherfs::core::DAY_MS);
    assert!(
        !vault
            .run(&["policy", "set", "key-epoch-rotation-days", "4294967296"])
            .unwrap()
            .status
            .success()
    );
    assert_eq!(read()["key_epoch_rotation_ms"], 90 * cipherfs::core::DAY_MS);
    assert_success(
        &vault
            .run(&["policy", "set", "key-epoch-rotation-days", "0"])
            .unwrap(),
    )
    .unwrap();
    assert_eq!(read()["key_epoch_rotation_ms"], 0);
}
