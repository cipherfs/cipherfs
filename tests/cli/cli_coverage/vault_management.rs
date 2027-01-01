//! Test Suite 01: Vault Management Commands
//!
//! Tests vault initialization, info display, status, unlock, lock, and password changes.
//! Based on cipherfs/docs/content/cli/README.md and user_manual.md

use super::{TestVault, assert_output_contains, assert_success, run_cipherfs_command};

// ============================================================================
// Test: cipherfs init - Create vault
// ============================================================================

#[test]
fn test_init_vault_creates_directory() {
    let temp = tempfile::tempdir().unwrap();
    let vault_path = temp.path().join("test-vault");
    let password = "test-password-123";

    // Create vault
    let output = run_cipherfs_command(
        &["init", "--path", vault_path.to_str().unwrap()],
        Some(password),
    )
    .unwrap();

    assert_success(&output).unwrap();

    // Verify vault structure exists
    assert!(vault_path.exists(), "Vault directory not created");
    assert!(
        vault_path.join("metadata.redb").exists(),
        "metadata.redb not found"
    );
    assert!(
        vault_path.join(".cipherfs-owner").is_dir(),
        "owner directory not found"
    );
}

#[test]
fn test_init_vault_with_environment_password() {
    let vault = TestVault::new().unwrap();

    // Vault should be initialized successfully
    assert!(vault.path.exists());
    assert!(vault.path.join("metadata.redb").exists());
}

// ============================================================================
// Test: cipherfs info - Display vault information
// ============================================================================

#[test]
fn test_info_displays_vault_information() {
    let vault = TestVault::new().unwrap();

    let output = vault.run(&["info"]).unwrap();

    assert_success(&output).unwrap();

    // Basic check that output contains vault info
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = format!("{}{}", stdout, stderr);

    assert!(
        combined.contains("vault")
            || combined.contains("Vault")
            || combined.contains("path")
            || combined.contains("Path"),
        "Info output doesn't contain expected vault information"
    );
}

#[test]
fn test_info_fails_for_nonexistent_vault() {
    let output = run_cipherfs_command(
        &["info", "--vault", "/nonexistent/vault/path"],
        Some("any-password"),
    )
    .unwrap();

    assert!(
        !output.status.success(),
        "Info should fail for nonexistent vault"
    );
}

// ============================================================================
// Test: cipherfs status - Display vault status
// ============================================================================

#[test]
fn test_status_displays_vault_status() {
    let vault = TestVault::new().unwrap();

    let output = vault.run(&["status"]).unwrap();

    assert_success(&output).unwrap();

    // Basic check that output contains status info
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = format!("{}{}", stdout, stderr);

    assert!(
        combined.contains("status")
            || combined.contains("Status")
            || combined.contains("file")
            || combined.contains("File"),
        "Status output doesn't contain expected status information"
    );
}

// ============================================================================
// Test: cipherfs unlock - Unlock vault
// ============================================================================

#[test]
fn test_unlock_vault_with_correct_password() {
    let vault = TestVault::new().unwrap();

    let output = vault.run(&["unlock"]).unwrap();

    assert_success(&output).unwrap();
}

#[test]
fn test_unlock_fails_with_wrong_password() {
    let vault = TestVault::new().unwrap();

    let output = vault
        .run_with_password(&["unlock"], "wrong-password")
        .unwrap();

    assert!(
        !output.status.success(),
        "Unlock should fail with wrong password"
    );
}

// ============================================================================
// Test: Vault persistence
// ============================================================================

#[test]
fn test_vault_persists_across_reopens() {
    let temp = tempfile::tempdir().unwrap();
    let vault_path = temp.path().join("test-vault");
    let password = "persistent-password";

    // Create and initialize vault
    let output = run_cipherfs_command(
        &["init", "--path", vault_path.to_str().unwrap()],
        Some(password),
    )
    .unwrap();
    assert_success(&output).unwrap();

    // Write a file
    let output = run_cipherfs_command(
        &[
            "write",
            "--vault",
            vault_path.to_str().unwrap(),
            "--path",
            "/test.txt",
            "--content",
            "Test data",
        ],
        Some(password),
    )
    .unwrap();
    assert_success(&output).unwrap();

    // Reopen vault (simulate new session)
    let output = run_cipherfs_command(
        &["info", "--vault", vault_path.to_str().unwrap()],
        Some(password),
    )
    .unwrap();
    assert_success(&output).unwrap();

    // File should still be accessible
    let output = run_cipherfs_command(
        &[
            "read",
            "--vault",
            vault_path.to_str().unwrap(),
            "--path",
            "/test.txt",
        ],
        Some(password),
    )
    .unwrap();
    assert_success(&output).unwrap();

    assert_output_contains(&output, "Test data").unwrap();
}

// ============================================================================
// Test: Vault path handling
// ============================================================================

#[test]
fn test_vault_with_relative_path() {
    let temp = tempfile::tempdir().unwrap();
    let vault_name = "relative-vault";
    let vault_path = temp.path().join(vault_name);

    let output = std::process::Command::new(super::cipherfs_bin())
        .current_dir(temp.path())
        .args(["init", "--path", vault_name])
        .env("CIPHERFS_PASSWORD_SECRET", "password")
        .output()
        .unwrap();
    assert_success(&output).unwrap();
    assert!(vault_path.exists());
}

#[test]
fn test_vault_with_absolute_path() {
    let temp = tempfile::tempdir().unwrap();
    let vault_path = temp.path().join("absolute-vault");

    // Create vault with absolute path
    let output = run_cipherfs_command(
        &["init", "--path", vault_path.to_str().unwrap()],
        Some("password"),
    )
    .unwrap();
    assert_success(&output).unwrap();

    // Verify it exists
    assert!(vault_path.exists());
}

// ============================================================================
// Test: recovery key - reset a forgotten password and join a client
// ============================================================================

fn run_with_recovery_key(
    args: &[&str],
    password: &str,
    recovery_key: &str,
) -> std::process::Output {
    std::process::Command::new(super::cipherfs_bin())
        .args(args)
        .env("CIPHERFS_PASSWORD_SECRET", password)
        .env("CIPHERFS_RECOVERY_KEY_SECRET", recovery_key)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn test_recovery_key_resets_password_and_keeps_the_device() {
    let temp = tempfile::tempdir().unwrap();
    let vault_path = temp.path().join("vault");
    let vault = vault_path.to_str().unwrap();
    let output = run_cipherfs_command(&["init", "--path", vault], Some("forgotten")).unwrap();
    assert_success(&output).unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let recovery_key = stdout
        .lines()
        .map(str::trim)
        .find(|line| line.len() == 65 && line.matches('-').count() == 10)
        .expect("init prints the recovery key once")
        .to_owned();

    let wrong = run_with_recovery_key(
        &["reset-password", "--vault", vault],
        "new-password",
        &format!(
            "{}{}",
            if recovery_key.starts_with("ZZZZZ") {
                "YYYYY"
            } else {
                "ZZZZZ"
            },
            &recovery_key[5..]
        ),
    );
    assert!(!wrong.status.success());
    assert_success(&run_with_recovery_key(
        &["reset-password", "--vault", vault],
        "new-password",
        &recovery_key,
    ))
    .unwrap();
    assert!(
        !run_cipherfs_command(&["list", "--vault", vault], Some("forgotten"))
            .unwrap()
            .status
            .success()
    );
    assert_success(
        &run_cipherfs_command(&["list", "--vault", vault], Some("new-password")).unwrap(),
    )
    .unwrap();

    // A vault that already has a key refuses to replace it.
    let again = run_cipherfs_command(
        &["set-up-recovery-key", "--vault", vault],
        Some("new-password"),
    )
    .unwrap();
    assert!(!again.status.success());
}

// ============================================================================
// Test: self-describing files at init and store add
// ============================================================================

#[test]
fn test_init_and_store_add_write_format_files_unless_switched_off() {
    let temp = tempfile::tempdir().unwrap();
    let described = temp.path().join("described");
    let plain = temp.path().join("plain");
    for (path, extra) in [(&described, None), (&plain, Some("--no-format-files"))] {
        let mut args = vec!["init", "--path", path.to_str().unwrap()];
        args.extend(extra);
        assert_success(&run_cipherfs_command(&args, Some("format-password")).unwrap()).unwrap();
    }
    for name in [
        "FORMAT.md",
        "recover.py",
        "recover_stream.py",
        "cipherfs.proto",
        "local_metadata.proto",
        "format-vectors/manifest.json",
    ] {
        assert!(described.join(name).is_file(), "{name}");
        assert!(!plain.join(name).exists(), "{name}");
    }
    assert!(!described.join("artifact_transport.proto").exists());
    assert!(!described.join("internal_finality.proto").exists());
    let local_schema = std::fs::read_to_string(described.join("local_metadata.proto")).unwrap();
    assert!(!local_schema.contains("message LocalFinalityAnchor"));
    assert!(!local_schema.contains("message LocalRetirementFinalizationReference"));
    assert!(!plain.join("format-vectors").exists());

    let vault = TestVault::new().unwrap();
    for (name, extra) in [
        ("store-described", None),
        ("store-plain", Some("--no-format-files")),
    ] {
        let store = temp.path().join(name);
        std::fs::create_dir(&store).unwrap();
        let mut args = vec![
            "store",
            "add",
            "directory",
            "--dir",
            store.to_str().unwrap(),
        ];
        args.extend(extra);
        assert_success(&vault.run(&args).unwrap()).unwrap();
        assert_eq!(store.join("FORMAT.md").is_file(), extra.is_none());
        assert_eq!(store.join("recover.py").is_file(), extra.is_none());
        assert_eq!(store.join("recover_stream.py").is_file(), extra.is_none());
    }
}
