//! CLI Coverage Tests
//!
//! This module provides comprehensive CLI command testing. It tests all documented
//! CLI commands to ensure they work correctly from a user perspective.
//!
//! ## Test Organization
//!
//! - `mod.rs`: Shared utilities and test infrastructure
//! - `vault_management.rs`: Test suite 01 - Vault management commands
//! - `file_operations.rs`: Test suite 02 - File operations commands
//! - `search_tools.rs`: Test suite 03 - Search and analysis tools
//! - `history_trash.rs`: Test suite 04 - Shared history and trash commands
//! - `sync_remote.rs`: Test suite 05 - Sync and remote commands
//! - `maintenance.rs`: Test suite 06 - Maintenance commands
//! - `daemon_optional.rs`: Test suite 07 - Daemon and optional features

// Test suite modules
pub mod attributes;
pub mod conflicts;
pub mod daemon_optional;
#[cfg(feature = "sync")]
pub mod devices;
pub mod directories;
pub mod export;
pub mod file_operations;
pub mod history_trash;
pub mod local_only;
pub mod maintenance;
pub mod objects;
#[cfg(feature = "iroh-p2p")]
pub mod p2p;
#[cfg(feature = "sync")]
pub mod real_sync;
pub mod search_tools;
pub mod streaming;
pub mod sync_remote;
pub mod vault_management;

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use tempfile::TempDir;

/// Get the path to the cipherfs binary
pub fn cipherfs_bin() -> PathBuf {
    // First check environment variable
    if let Ok(bin) = env::var("CIPHERFS_BIN") {
        return PathBuf::from(bin);
    }

    PathBuf::from(env!("CARGO_BIN_EXE_cipherfs"))
}

/// Test vault manager
pub struct TestVault {
    _temp_dir: TempDir,
    pub path: PathBuf,
    pub password: String,
}

impl TestVault {
    /// Create a new test vault with a random password
    pub fn new() -> Result<Self, Box<dyn std::error::Error>> {
        Self::with_password("test-password-12345")
    }

    /// Create a new test vault with a specific password
    pub fn with_password(password: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let temp_dir = TempDir::new()?;
        let path = temp_dir.path().join("test-vault");
        fs::create_dir_all(&path)?;

        // Initialize the vault
        let output =
            run_cipherfs_command(&["init", "--path", path.to_str().unwrap()], Some(password))?;

        if !output.status.success() {
            return Err(format!(
                "Failed to initialize vault: {}",
                String::from_utf8_lossy(&output.stderr)
            )
            .into());
        }

        Ok(Self {
            _temp_dir: temp_dir,
            path,
            password: password.to_string(),
        })
    }

    /// Get the vault path as a string
    pub fn path_str(&self) -> String {
        self.path.to_str().unwrap().to_string()
    }

    /// Run a cipherfs command on this vault
    pub fn run(&self, args: &[&str]) -> Result<Output, Box<dyn std::error::Error>> {
        let mut full_args = args.to_vec();
        let path_str = self.path_str();
        full_args.extend_from_slice(&["--vault", &path_str]);
        run_cipherfs_command(&full_args, Some(&self.password))
    }

    /// Run a cipherfs command on this vault with a custom password
    pub fn run_with_password(
        &self,
        args: &[&str],
        password: &str,
    ) -> Result<Output, Box<dyn std::error::Error>> {
        let mut full_args = args.to_vec();
        let path_str = self.path_str();
        full_args.extend_from_slice(&["--vault", &path_str]);
        run_cipherfs_command(&full_args, Some(password))
    }

    /// Authorize a real signed enrollment and persist a second device.
    #[cfg(feature = "sync")]
    pub fn create_replica(&self) -> Result<Self, Box<dyn std::error::Error>> {
        let temp_dir = TempDir::new()?;
        let path = temp_dir.path().join("replica");
        let source = cipherfs::core::Vault::open(&self.path, &self.password)?;
        let pending = cipherfs::core::vault::PendingDevice::new("CLI replica")?;
        let bundle = source.enroll_device(&pending.request()?)?;
        pending.complete(
            &path,
            &self.password,
            &bundle,
            cipherfs::core::LogicalArtifactLimits::default(),
        )?;
        Ok(Self {
            _temp_dir: temp_dir,
            path,
            password: self.password.clone(),
        })
    }
}

/// Run a cipherfs command with optional password via environment variable
pub fn run_cipherfs_command(
    args: &[&str],
    password: Option<&str>,
) -> Result<Output, Box<dyn std::error::Error>> {
    let bin = cipherfs_bin();

    if !bin.exists() {
        return Err(format!("CipherFS binary not found at {:?}", bin).into());
    }

    let mut cmd = Command::new(&bin);
    cmd.args(args);

    if let Some(pwd) = password {
        cmd.env("CIPHERFS_PASSWORD_SECRET", pwd);
    }

    // Never let an unexpected prompt block a non-interactive regression.
    cmd.stdin(std::process::Stdio::null());
    cmd.env("TOKIO_WORKER_THREADS", "2");

    Ok(cmd.output()?)
}

/// Assert that command output contains expected text
pub fn assert_output_contains(output: &Output, text: &str) -> Result<(), String> {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    if stdout.contains(text) || stderr.contains(text) {
        Ok(())
    } else {
        Err(format!(
            "Output does not contain expected text '{}'\nstdout: {}\nstderr: {}",
            text, stdout, stderr
        ))
    }
}

/// Assert that command output does NOT contain expected text
pub fn assert_output_not_contains(output: &Output, text: &str) -> Result<(), String> {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    if !stdout.contains(text) && !stderr.contains(text) {
        Ok(())
    } else {
        Err(format!(
            "Output unexpectedly contains text '{}'\nstdout: {}\nstderr: {}",
            text, stdout, stderr
        ))
    }
}

/// Assert command succeeded
pub fn assert_success(output: &Output) -> Result<(), String> {
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "Command failed with exit code: {:?}\nstdout: {}\nstderr: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ))
    }
}

/// Assert command failed
pub fn assert_failure(output: &Output) -> Result<(), String> {
    if !output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "Command unexpectedly succeeded\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cipherfs_binary_exists() {
        let bin = cipherfs_bin();
        assert!(bin.exists(), "CipherFS binary not found at {:?}", bin);
    }

    #[test]
    fn test_test_vault_creation() {
        let vault = TestVault::new().unwrap();
        assert!(vault.path.exists());
        assert!(vault.path.join("metadata.redb").exists());
        assert!(vault.path.join(".cipherfs-owner").is_dir());
    }
}
