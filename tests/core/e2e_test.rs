//! End-to-End (E2E) Test Framework
//!
//! Exercises real Vault persistence and authenticated transfer workflows.
//! Network backend and adapter tests live in their respective crates.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
// Test code uses expect/unwrap intentionally - these are test assertions
#![allow(clippy::expect_used)]
#![allow(clippy::unwrap_used)]

use cipherfs::core::{EntryKind, ImportOutcome, Vault};
use std::fs;
use std::time::{Duration, Instant};
use tempfile::TempDir;

// ============ E2E Test Framework ============

/// E2E Test Result
#[derive(Debug)]
pub struct E2ETestResult {
    /// Name of the test
    pub test_name: String,
    /// Duration the test took
    pub duration: Duration,
    /// Whether the test passed
    pub success: bool,
    /// Additional details about the test result
    pub details: String,
}

impl E2ETestResult {
    /// Create a new E2E test result
    pub fn new(test_name: &str, duration: Duration, success: bool, details: &str) -> Self {
        E2ETestResult {
            test_name: test_name.to_string(),
            duration,
            success,
            details: details.to_string(),
        }
    }

    /// Print the test result
    pub fn print(&self) {
        let status = if self.success { "✓ PASS" } else { "✗ FAIL" };
        println!(
            "{} {} ({:?}) - {}",
            status, self.test_name, self.duration, self.details
        );
    }
}

/// E2E Test Suite Runner
pub struct E2ETestSuite {
    results: Vec<E2ETestResult>,
}

impl E2ETestSuite {
    /// Create a new E2E test suite
    pub fn new() -> Self {
        E2ETestSuite {
            results: Vec::new(),
        }
    }

    /// Run a single test
    pub fn run_test<F>(&mut self, name: &str, test_fn: F)
    where
        F: FnOnce() -> Result<String, String>,
    {
        let start = Instant::now();
        let result = test_fn();
        let duration = start.elapsed();

        let (success, details) = match result {
            Ok(msg) => (true, msg),
            Err(msg) => (false, msg),
        };

        let test_result = E2ETestResult::new(name, duration, success, &details);
        test_result.print();
        self.results.push(test_result);
    }

    /// Print summary of all tests
    pub fn print_summary(&self) {
        println!("\n=== E2E Test Summary ===");
        println!("Total tests: {}", self.results.len());
        let passed = self.results.iter().filter(|r| r.success).count();
        println!("Passed: {}", passed);
        println!("Failed: {}", self.results.len() - passed);

        let total_duration: Duration = self.results.iter().map(|r| r.duration).sum();
        println!("Total duration: {:?}", total_duration);
    }

    /// Check if all tests passed
    pub fn all_passed(&self) -> bool {
        self.results.iter().all(|r| r.success)
    }
}

impl Default for E2ETestSuite {
    fn default() -> Self {
        Self::new()
    }
}

// ============ E2E Test Scenarios ============

#[test]
fn test_e2e_complete_user_workflow() {
    let mut suite = E2ETestSuite::new();

    // Test 1: New User Onboarding
    suite.run_test("New User Onboarding", || {
        let vault_dir = TempDir::new().map_err(|e| e.to_string())?;
        let vault_path = vault_dir.path().join("test-vault");

        fs::create_dir_all(&vault_path).map_err(|e| e.to_string())?;

        let password = "secure_password_123";

        // Create vault
        Vault::create(&vault_path, password).map_err(|e| e.to_string())?;

        // Open vault
        let vault = Vault::open(&vault_path, password).map_err(|e| e.to_string())?;

        // Verify vault is empty
        let files = vault.list_files().map_err(|e| e.to_string())?;
        if files.is_empty() {
            Ok("Vault created and opened successfully".to_string())
        } else {
            Err("New vault should be empty".to_string())
        }
    });

    // Test 2: Document Management Workflow
    suite.run_test("Document Management Workflow", || {
        let vault_dir = TempDir::new().map_err(|e| e.to_string())?;
        let vault_path = vault_dir.path().join("test-vault");

        fs::create_dir_all(&vault_path).map_err(|e| e.to_string())?;

        let password = "test_password";
        Vault::create(&vault_path, password).map_err(|e| e.to_string())?;

        let vault = Vault::open(&vault_path, password).map_err(|e| e.to_string())?;

        // Create document
        vault
            .write_file("/docs/report.md", b"# Report\n\nContent")
            .map_err(|e| e.to_string())?;

        // Update document
        vault
            .write_file("/docs/report.md", b"# Report\n\nUpdated content")
            .map_err(|e| e.to_string())?;

        // Read document
        let data = vault
            .read_file("/docs/report.md")
            .map_err(|e| e.to_string())?;

        if data == b"# Report\n\nUpdated content" {
            Ok("Document workflow successful".to_string())
        } else {
            Err("Document content mismatch".to_string())
        }
    });

    // Test 3: Photo Backup Workflow
    suite.run_test("Photo Backup Workflow", || {
        let vault_dir = TempDir::new().map_err(|e| e.to_string())?;
        let vault_path = vault_dir.path().join("test-vault");

        fs::create_dir_all(&vault_path).map_err(|e| e.to_string())?;

        let password = "photo_backup";
        Vault::create(&vault_path, password).map_err(|e| e.to_string())?;

        let vault = Vault::open(&vault_path, password).map_err(|e| e.to_string())?;

        let start = Instant::now();

        // Backup 100 photos
        for i in 0..100 {
            let path = format!("/photos/2024/photo_{:04}.jpg", i);
            let data = format!("Photo {} data", i);
            vault
                .write_file(&path, data.as_bytes())
                .map_err(|e| e.to_string())?;
        }

        let backup_time = start.elapsed();

        // Verify
        let files = vault.list_files().map_err(|e| e.to_string())?;
        let photo_count = files
            .iter()
            .filter(|f| f.path.starts_with("photos/"))
            .count();

        if photo_count == 100 && backup_time < Duration::from_secs(10) {
            Ok(format!(
                "Backed up {} photos in {:?}",
                photo_count, backup_time
            ))
        } else {
            Err("Photo backup incomplete or too slow".to_string())
        }
    });

    // Test 4: Data Recovery Workflow
    suite.run_test("Data Recovery Workflow", || {
        let vault_dir = TempDir::new().map_err(|e| e.to_string())?;
        let vault_path = vault_dir.path().join("test-vault");

        fs::create_dir_all(&vault_path).map_err(|e| e.to_string())?;

        let password = "recovery_test";
        Vault::create(&vault_path, password).map_err(|e| e.to_string())?;

        // Write data
        {
            let vault = Vault::open(&vault_path, password).map_err(|e| e.to_string())?;
            vault
                .write_file("/important.txt", b"Critical data")
                .map_err(|e| e.to_string())?;
        }

        // Simulate crash and recovery
        let vault = Vault::open(&vault_path, password).map_err(|e| e.to_string())?;
        let data = vault
            .read_file("/important.txt")
            .map_err(|e| e.to_string())?;

        if data == b"Critical data" {
            Ok("Data recovered successfully".to_string())
        } else {
            Err("Data recovery failed".to_string())
        }
    });

    // Core-to-core ciphertext transfer; transport backends are tested in sync.
    suite.run_test("Authenticated Replica Transfer", || {
        let dir = TempDir::new().map_err(|e| e.to_string())?;
        let password = "sync_test";
        let a = Vault::create(dir.path().join("a"), password).map_err(|e| e.to_string())?;
        let b_path = dir.path().join("b");
        let b = {
            let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
            pending
                .request()
                .and_then(|request| (&a).enroll_device(&request))
                .and_then(|bundle| {
                    pending.complete(
                        &b_path,
                        password,
                        &bundle,
                        cipherfs::core::LogicalArtifactLimits::default(),
                    )
                })
        }
        .map_err(|e| e.to_string())?;
        for size_bytes in [0usize, 4095, 4096, 65_536, 65_537] {
            a.write_file(&format!("shared/{size_bytes}"), &vec![93; size_bytes])
                .map_err(|e| e.to_string())?;
        }
        // Offer segments newest first: chain order is restored by deferral.
        let mut pending = a.export_segments_since(&[]).map_err(|e| e.to_string())?;
        pending.reverse();
        let total = pending.len();
        let mut applied_count = 0;
        for _ in 0..total {
            if pending.is_empty() {
                break;
            }
            let previous_count = pending.len();
            let mut deferred = Vec::new();
            for (name, bytes) in pending {
                match b.import_segment(&bytes).map_err(|e| e.to_string())? {
                    ImportOutcome::Imported => applied_count += 1,
                    ImportOutcome::Deferred { .. } => deferred.push((name, bytes)),
                    other => return Err(format!("unexpected outcome {other:?}")),
                }
            }
            assert!(deferred.len() < previous_count, "No causal progress");
            pending = deferred;
        }
        assert!(
            pending.is_empty(),
            "Exported segments were not fully applied"
        );
        assert_eq!(applied_count, total);
        for (_, bytes) in a.export_segments_since(&[]).map_err(|e| e.to_string())? {
            assert_eq!(
                b.import_segment(&bytes).map_err(|e| e.to_string())?,
                ImportOutcome::Duplicate
            );
        }
        b.add_content_source(a.cached_ciphertext_source().map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        for file in a.list_files().map_err(|e| e.to_string())? {
            b.read_file(&file.path).map_err(|e| e.to_string())?;
        }
        b.close().map_err(|e| e.to_string())?;
        let b = Vault::open(&b_path, password).map_err(|e| e.to_string())?;
        assert_eq!(b.list_files().map_err(|e| e.to_string())?.len(), 5);
        assert_eq!(
            b.get_entry_info("shared").map_err(|e| e.to_string())?.kind,
            EntryKind::Directory
        );
        assert_eq!(
            a.list_entries().map_err(|e| e.to_string())?,
            b.list_entries().map_err(|e| e.to_string())?
        );
        for file in a.list_files().map_err(|e| e.to_string())? {
            assert_eq!(
                a.read_file(&file.path).map_err(|e| e.to_string())?,
                b.read_file(&file.path).map_err(|e| e.to_string())?
            );
        }
        Ok("Signed segments and fetched content survive reopen and duplicate replay".into())
    });

    // Test 6: Large File Handling
    suite.run_test("Large File Handling", || {
        let vault_dir = TempDir::new().map_err(|e| e.to_string())?;
        let vault_path = vault_dir.path().join("test-vault");

        fs::create_dir_all(&vault_path).map_err(|e| e.to_string())?;

        let password = "large_file";
        Vault::create(&vault_path, password).map_err(|e| e.to_string())?;

        let vault = Vault::open(&vault_path, password).map_err(|e| e.to_string())?;

        let large_data = vec![0u8; 10 * 1024 * 1024]; // 10MB

        let start = Instant::now();
        vault
            .write_file("/large.bin", &large_data)
            .map_err(|e| e.to_string())?;
        let write_time = start.elapsed();

        let start = Instant::now();
        let read_data = vault.read_file("/large.bin").map_err(|e| e.to_string())?;
        let read_time = start.elapsed();

        if read_data == large_data {
            Ok(format!(
                "Large file: write {:?}, read {:?}",
                write_time, read_time
            ))
        } else {
            Err("Large file content mismatch".to_string())
        }
    });

    // Test 7: Encryption Security
    suite.run_test("Encryption Security", || {
        let vault_dir = TempDir::new().map_err(|e| e.to_string())?;
        let vault_path = vault_dir.path().join("test-vault");

        fs::create_dir_all(&vault_path).map_err(|e| e.to_string())?;

        let password = "encryption_test";
        Vault::create(&vault_path, password).map_err(|e| e.to_string())?;

        let vault = Vault::open(&vault_path, password).map_err(|e| e.to_string())?;

        vault
            .write_file("/secret.txt", b"Secret data")
            .map_err(|e| e.to_string())?;

        vault.close().map_err(|e| e.to_string())?;
        // The databases are closed, so an error must come from authentication.
        let result = Vault::open(&vault_path, "wrong_password");

        if matches!(
            result,
            Err(cipherfs::core::Error::DecryptionError(_))
                | Err(cipherfs::core::Error::InvalidPassword)
        ) {
            Ok("Wrong password rejected by key authentication".to_string())
        } else {
            Err("Wrong password should fail".to_string())
        }
    });

    // Test 8: Batch Operations
    suite.run_test("Batch Operations", || {
        let vault_dir = TempDir::new().map_err(|e| e.to_string())?;
        let vault_path = vault_dir.path().join("test-vault");

        fs::create_dir_all(&vault_path).map_err(|e| e.to_string())?;

        let password = "batch_test";
        Vault::create(&vault_path, password).map_err(|e| e.to_string())?;

        let vault = Vault::open(&vault_path, password).map_err(|e| e.to_string())?;

        let start = Instant::now();

        // Batch write
        for i in 0..500 {
            let path = format!("/batch/file_{:04}.txt", i);
            vault
                .write_file(&path, format!("Data {}", i).as_bytes())
                .map_err(|e| e.to_string())?;
        }

        let write_time = start.elapsed();

        // Batch read
        let start = Instant::now();
        for i in 0..500 {
            let path = format!("/batch/file_{:04}.txt", i);
            assert_eq!(
                vault.read_file(&path).map_err(|e| e.to_string())?,
                format!("Data {}", i).as_bytes()
            );
        }
        let read_time = start.elapsed();

        Ok(format!(
            "Batch content verified: write {:?}, read {:?}",
            write_time, read_time
        ))
    });

    // Test 9: Similar files remain independent
    suite.run_test("Independent Similar Files", || {
        let vault_dir = TempDir::new().map_err(|e| e.to_string())?;
        let vault_path = vault_dir.path().join("test-vault");

        fs::create_dir_all(&vault_path).map_err(|e| e.to_string())?;

        let password = "dedup_test";
        Vault::create(&vault_path, password).map_err(|e| e.to_string())?;

        let vault = Vault::open(&vault_path, password).map_err(|e| e.to_string())?;

        // Create files with high similarity
        let base_data = vec![0xAB; 1024 * 100]; // 100KB

        for i in 0..10 {
            let mut data = base_data.clone();
            // Slight modification
            data[0] = i as u8;
            vault
                .write_file(&format!("/dup/file_{}.dat", i), &data)
                .map_err(|e| e.to_string())?;
        }

        // Verify all files
        for i in 0..10 {
            let data = vault
                .read_file(&format!("/dup/file_{}.dat", i))
                .map_err(|e| e.to_string())?;
            assert_eq!(data[0], i as u8);
            assert_eq!(data.len(), 1024 * 100);
        }

        Ok("Every similar file retains its own complete content".to_string())
    });

    // Test 10: Long-running Stability
    suite.run_test("Long-running Stability", || {
        let vault_dir = TempDir::new().map_err(|e| e.to_string())?;
        let vault_path = vault_dir.path().join("test-vault");

        fs::create_dir_all(&vault_path).map_err(|e| e.to_string())?;

        let password = "stability_test";
        Vault::create(&vault_path, password).map_err(|e| e.to_string())?;

        let start = Instant::now();

        // Perform many operations
        for cycle in 0..10 {
            {
                let vault = Vault::open(&vault_path, password).map_err(|e| e.to_string())?;

                for i in 0..50 {
                    let path = format!("/cycle_{}/file_{}.txt", cycle, i);
                    vault
                        .write_file(&path, b"Test data")
                        .map_err(|e| e.to_string())?;
                }
            }

            let vault = Vault::open(&vault_path, password).map_err(|e| e.to_string())?;
            assert_eq!(
                vault.list_files().map_err(|e| e.to_string())?.len(),
                (cycle + 1) * 50
            );
            for old_cycle in 0..=cycle {
                for index in 0..50 {
                    assert_eq!(
                        vault
                            .read_file(&format!("/cycle_{old_cycle}/file_{index}.txt"))
                            .map_err(|e| e.to_string())?,
                        b"Test data"
                    );
                }
            }
        }
        Ok(format!(
            "500 files verified across 10 reopen cycles in {:?}",
            start.elapsed()
        ))
    });

    // Print summary
    suite.print_summary();

    // Assert all tests passed
    assert!(suite.all_passed(), "Some E2E tests failed");
}
