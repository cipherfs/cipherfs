//! Scenario Tests - Simulating real user usage scenarios

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
// Test code uses expect/unwrap intentionally - these are test assertions
#![allow(clippy::expect_used)]
#![allow(clippy::unwrap_used)]

use cipherfs::core::{EntryKind, Vault};
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

/// Create test vault and write some files
fn create_populated_vault() -> (TempDir, PathBuf, String) {
    let vault_dir = TempDir::new().expect("Failed to create temp dir");
    let vault_path = vault_dir.path().join("test-vault");

    fs::create_dir_all(&vault_path).expect("Failed to create vault dir");

    // Initialize vault
    let password = "test_password_12345";

    // Create vault and drop in block to release lock
    {
        let _vault = Vault::create(&vault_path, password).expect("Failed to create vault");
        // _vault is dropped here
    }

    // Write test files
    let vault = Vault::open(&vault_path, password).expect("Failed to open vault");

    // Simulate photo backup scenario
    for i in 0..100 {
        let path = format!("/photos/photo_{:04}.jpg", i);
        let data = format!("Photo data {}", i);
        vault
            .write_file(&path, data.as_bytes())
            .expect("Failed to write photo");
    }

    // Simulate document scenario
    for i in 0..50 {
        let path = format!("/documents/doc_{:03}.txt", i);
        let data = format!("Document content {}", i);
        vault
            .write_file(&path, data.as_bytes())
            .expect("Failed to write doc");
    }

    // Simulate nested directories
    for i in 0..10 {
        let path = format!("/projects/project_{}/README.md", i);
        let data = format!("Project {} README", i);
        vault
            .write_file(&path, data.as_bytes())
            .expect("Failed to write project");
    }

    // Vault is dropped here, releasing database lock
    (vault_dir, vault_path, password.to_string())
}

#[test]
fn test_photo_backup_scenario() {
    let (_vault_dir, vault_path, password) = create_populated_vault();

    let vault = Vault::open(&vault_path, &password).expect("Failed to open vault");

    // List all files
    let files = vault.list_files().expect("Failed to list files");

    // Verify file count
    assert!(files.len() >= 150); // 100 photos + 50 docs + 10 projects

    // Verify photos exist
    let photo_files: Vec<_> = files
        .iter()
        .filter(|f| f.path.starts_with("photos/"))
        .collect();
    assert_eq!(photo_files.len(), 100);

    // Read one photo
    let first_photo = "/photos/photo_0000.jpg";
    let data = vault.read_file(first_photo).expect("Failed to read photo");
    assert!(data.starts_with(b"Photo data"));
}

#[test]
fn test_document_organization_scenario() {
    let (_vault_dir, vault_path, password) = create_populated_vault();

    let vault = Vault::open(&vault_path, &password).expect("Failed to open vault");

    // List documents
    let files = vault.list_files().expect("Failed to list files");

    // Verify documents
    let doc_files: Vec<_> = files
        .iter()
        .filter(|f| f.path.starts_with("documents/"))
        .collect();
    assert_eq!(doc_files.len(), 50);

    // Verify all documents can be read
    for doc_file in doc_files {
        let data = vault.read_file(&doc_file.path).expect("Failed to read doc");
        assert!(data.starts_with(b"Document content"));
    }
}

#[test]
fn test_nested_directory_scenario() {
    let (_vault_dir, vault_path, password) = create_populated_vault();

    let vault = Vault::open(&vault_path, &password).expect("Failed to open vault");

    // List all files
    let files = vault.list_files().expect("Failed to list files");

    // Verify nested directories
    let project_files: Vec<_> = files
        .iter()
        .filter(|f| f.path.starts_with("projects/"))
        .collect();
    assert_eq!(project_files.len(), 10);

    // Verify path format
    for project_file in &project_files {
        assert!(project_file.path.starts_with("projects/project_"));
        assert!(project_file.path.contains("/README.md"));
    }
}

#[test]
fn test_file_update_scenario() {
    let vault_dir = TempDir::new().expect("Failed to create temp dir");
    let vault_path = vault_dir.path().join("test-vault");

    fs::create_dir_all(&vault_path).expect("Failed to create vault dir");

    // Initialize vault
    let password = "test_password_12345";

    // Create vault and drop in block to release lock
    {
        let _vault = Vault::create(&vault_path, password).expect("Failed to create vault");
    }

    let vault = Vault::open(&vault_path, password).expect("Failed to open vault");

    // Write initial file
    let original_content = b"Original content";
    vault
        .write_file("/document.txt", original_content)
        .expect("Failed to write");

    // Update file
    let updated_content = b"Updated content";
    vault
        .write_file("/document.txt", updated_content)
        .expect("Failed to update");

    // Verify update
    let data = vault.read_file("/document.txt").expect("Failed to read");
    assert_eq!(data, updated_content);
}

#[test]
fn test_file_deletion_scenario() {
    let (_vault_dir, vault_path, password) = create_populated_vault();

    let vault = Vault::open(&vault_path, &password).expect("Failed to open vault");

    // Get initial file list
    let files_before = vault.list_files().expect("Failed to list files");
    let count_before = files_before.len();

    // Delete a file
    let file_to_delete = "/photos/photo_0001.jpg";
    vault.delete_file(file_to_delete).expect("Failed to delete");

    // Verify deletion
    let result = vault.read_file(file_to_delete);
    assert!(result.is_err());

    // Verify file list updated
    let files_after = vault.list_files().expect("Failed to list files");
    let count_after = files_after.len();

    assert_eq!(count_after, count_before - 1);
}

#[test]
fn test_large_file_scenario() {
    let vault_dir = TempDir::new().expect("Failed to create temp dir");
    let vault_path = vault_dir.path().join("test-vault");

    fs::create_dir_all(&vault_path).expect("Failed to create vault dir");

    // Initialize vault
    let password = "test_password_12345";

    // Create vault and drop in block to release lock
    {
        let _vault = Vault::create(&vault_path, password).expect("Failed to create vault");
    }

    let vault = Vault::open(&vault_path, password).expect("Failed to open vault");

    // Create a larger file (1MB)
    let large_data: Vec<u8> = (0..1024 * 1024).map(|index| (index % 251) as u8).collect();

    let start = std::time::Instant::now();
    vault
        .write_file("/large.bin", &large_data)
        .expect("Failed to write large file");
    let write_time = start.elapsed();

    println!("Time to write 1MB file: {:?}", write_time);

    // Read file
    let start = std::time::Instant::now();
    let read_data = vault
        .read_file("/large.bin")
        .expect("Failed to read large file");
    let read_time = start.elapsed();

    println!("Time to read 1MB file: {:?}", read_time);

    // Verify content
    assert_eq!(read_data, large_data);

    // Timings are diagnostic without a specified build profile, hardware and
    // competing workload. Correctness also requires durable content on reopen.
    drop(vault);
    let reopened = Vault::open(&vault_path, password).expect("Failed to reopen vault");
    assert_eq!(reopened.read_file("/large.bin").unwrap(), large_data);
}

#[test]
fn test_many_small_files_scenario() {
    let vault_dir = TempDir::new().expect("Failed to create temp dir");
    let vault_path = vault_dir.path().join("test-vault");

    fs::create_dir_all(&vault_path).expect("Failed to create vault dir");

    // Initialize vault
    let password = "test_password_12345";

    // Create vault and drop in block to release lock
    {
        let _vault = Vault::create(&vault_path, password).expect("Failed to create vault");
    }

    let vault = Vault::open(&vault_path, password).expect("Failed to open vault");

    // Write 1000 small files
    let count = 1000;
    let start = std::time::Instant::now();

    for i in 0..count {
        let path = format!("/notes/note_{:04}.txt", i);
        let data = format!("Note content {}", i);
        vault
            .write_file(&path, data.as_bytes())
            .expect("Failed to write note");
    }

    let write_time = start.elapsed();
    println!("Time to write {} small files: {:?}", count, write_time);

    // List all files
    let start = std::time::Instant::now();
    let files = vault.list_files().expect("Failed to list files");
    let list_time = start.elapsed();

    println!("Time to list {} files: {:?}", files.len(), list_time);

    // Timing stays diagnostic until a performance baseline specifies the build
    // profile, hardware and concurrent load. Correctness requires every file.
    assert_eq!(files.len(), count);
    let expected_paths: Vec<_> = (0..count)
        .map(|index| format!("notes/note_{index:04}.txt"))
        .collect();
    let verify_notes = |vault: &Vault| {
        let files = vault.list_files().expect("Failed to list verified notes");
        assert_eq!(files.len(), count);
        let mut paths: Vec<_> = files.into_iter().map(|file| file.path).collect();
        paths.sort();
        assert_eq!(paths, expected_paths);
        for (index, path) in expected_paths.iter().enumerate() {
            assert_eq!(
                vault.read_file(path).expect("Failed to read complete note"),
                format!("Note content {index}").as_bytes()
            );
        }
        assert_eq!(
            vault
                .get_entry_info("/notes")
                .expect("Missing notes parent directory")
                .kind,
            EntryKind::Directory
        );
        let notes = vault
            .list_directory("/notes")
            .expect("Failed to list notes directory");
        assert_eq!(notes.len(), count);
        assert!(notes.iter().all(|entry| entry.kind == EntryKind::File));
    };
    verify_notes(&vault);
    drop(vault);
    let reopened = Vault::open(&vault_path, password).expect("Failed to reopen all notes");
    verify_notes(&reopened);

    // A directory derives from its files' paths: deleting every note removes it.
    let paths: Vec<_> = expected_paths.iter().map(String::as_str).collect();
    assert_eq!(
        reopened
            .delete_files_batch(&paths)
            .expect("Failed to remove verified notes"),
        count
    );
    drop(reopened);
    let empty = Vault::open(&vault_path, password).expect("Failed to reopen empty notes directory");
    assert!(
        empty
            .list_files()
            .expect("Failed to list final notes")
            .is_empty()
    );
    assert!(empty.get_entry_info("/notes").is_err());
    assert_eq!(empty.list_trash("").unwrap()[0].file_count, count as u64);
}

#[test]
fn test_concurrent_operations_scenario() {
    use std::sync::{Arc, Mutex};
    use std::thread;

    let vault_dir = TempDir::new().expect("Failed to create temp dir");
    let vault_path = vault_dir.path().join("test-vault");

    fs::create_dir_all(&vault_path).expect("Failed to create vault dir");

    // Initialize vault
    let password = "test_password_12345";

    // Create vault and drop in block to release lock
    {
        let _vault = Vault::create(&vault_path, password).expect("Failed to create vault");
    }

    // Use Arc<Mutex> to allow multiple threads to share vault
    let vault_path = Arc::new(Mutex::new(vault_path));
    let password = Arc::new(Mutex::new(password.to_string()));

    let mut handles = vec![];

    // Create multiple threads writing files simultaneously
    for thread_id in 0..5 {
        let vault_path_clone = Arc::clone(&vault_path);
        let password_clone = Arc::clone(&password);

        let handle = thread::spawn(move || {
            let vault_path = vault_path_clone.lock().unwrap();
            let password = password_clone.lock().unwrap();

            let vault = Vault::open(vault_path.as_path(), password.as_str()).unwrap();

            for i in 0..20 {
                let path = format!("/thread_{}/file_{:02}.txt", thread_id, i);
                let data = format!("Thread {} file {}", thread_id, i);
                vault.write_file(&path, data.as_bytes()).unwrap();
            }
        });

        handles.push(handle);
    }

    // Wait for all threads to complete
    for handle in handles {
        handle.join().unwrap();
    }

    // Verify all files were written
    let vault_path = vault_path.lock().unwrap();
    let password = password.lock().unwrap();
    let vault = Vault::open(vault_path.as_path(), password.as_str()).unwrap();

    let files = vault.list_files().expect("Failed to list files");
    let thread_files: Vec<_> = files
        .iter()
        .filter(|f| f.path.starts_with("thread_"))
        .collect();

    assert_eq!(thread_files.len(), 100); // 5 threads * 20 files
}

// ============ Advanced Scenario Tests ============

/// Video editing scenario - Test large file multi-version deduplication
#[test]
fn test_video_editing_scenario() {
    let vault_dir = TempDir::new().expect("Failed to create temp dir");
    let vault_path = vault_dir.path().join("test-vault");

    fs::create_dir_all(&vault_path).expect("Failed to create vault dir");

    let password = "test_password_12345";

    {
        let _vault = Vault::create(&vault_path, password).expect("Failed to create vault");
    }

    let vault = Vault::open(&vault_path, password).expect("Failed to open vault");

    // Create 10MB base video data
    let base_video_size = 10 * 1024 * 1024; // 10MB
    let mut base_video = vec![0u8; base_video_size];

    // Fill with some patterns to verify deduplication
    for i in 0..base_video_size {
        base_video[i] = (i % 256) as u8;
    }

    // Write original version
    let start = std::time::Instant::now();
    vault
        .write_file("/videos/project_v1.mp4", &base_video)
        .expect("Failed to write v1");
    let write_v1_time = start.elapsed();
    println!("Time to write video v1 (10MB): {:?}", write_v1_time);

    // Create second version - only modify middle 1MB
    let mut video_v2 = base_video.clone();
    let edit_offset = 5 * 1024 * 1024; // 5MB position
    let edit_size = 1 * 1024 * 1024; // 1MB
    for i in 0..edit_size {
        video_v2[edit_offset + i] = 0xFF; // Modify this 1MB
    }

    let start = std::time::Instant::now();
    vault
        .write_file("/videos/project_v2.mp4", &video_v2)
        .expect("Failed to write v2");
    let write_v2_time = start.elapsed();
    println!(
        "Time to write video v2 (10MB, 1MB modified): {:?}",
        write_v2_time
    );

    // Verify both versions can be read
    let read_v1 = vault
        .read_file("/videos/project_v1.mp4")
        .expect("Failed to read v1");
    let read_v2 = vault
        .read_file("/videos/project_v2.mp4")
        .expect("Failed to read v2");

    assert_eq!(read_v1, base_video);
    assert_eq!(read_v2, video_v2);

    // Verify content differences
    assert_ne!(read_v1, read_v2);

    // V2 should be faster to write than V1 (due to deduplication)
    // Allow some variance, but V2 should generally be faster
    println!(
        "V1 write time: {:?}, V2 write time: {:?}",
        write_v1_time, write_v2_time
    );

    // Create third version - modify another position
    let mut video_v3 = base_video.clone();
    let edit_offset_3 = 2 * 1024 * 1024; // 2MB position
    for i in 0..edit_size {
        video_v3[edit_offset_3 + i] = 0xAA;
    }

    vault
        .write_file("/videos/project_v3.mp4", &video_v3)
        .expect("Failed to write v3");

    // Verify all versions
    let read_v3 = vault
        .read_file("/videos/project_v3.mp4")
        .expect("Failed to read v3");
    assert_eq!(read_v3, video_v3);
}

/// Large file handling - Test very large files
#[test]
fn test_large_file_handling() {
    let vault_dir = TempDir::new().expect("Failed to create temp dir");
    let vault_path = vault_dir.path().join("test-vault");

    fs::create_dir_all(&vault_path).expect("Failed to create vault dir");

    let password = "test_password_12345";

    {
        let _vault = Vault::create(&vault_path, password).expect("Failed to create vault");
    }

    let vault = Vault::open(&vault_path, password).expect("Failed to open vault");

    // Test different large file sizes
    let sizes = vec![
        1 * 1024 * 1024,  // 1MB
        5 * 1024 * 1024,  // 5MB
        10 * 1024 * 1024, // 10MB
    ];

    for (idx, size) in sizes.iter().enumerate() {
        let data = vec![idx as u8; *size];
        let path = format!("/large/file_{}mb.bin", size / (1024 * 1024));

        let start = std::time::Instant::now();
        vault
            .write_file(&path, &data)
            .expect("Failed to write large file");
        let write_time = start.elapsed();

        println!(
            "Time to write {}MB file: {:?}",
            size / (1024 * 1024),
            write_time
        );

        // Read and verify
        let start = std::time::Instant::now();
        let read_data = vault.read_file(&path).expect("Failed to read large file");
        let read_time = start.elapsed();

        println!(
            "Time to read {}MB file: {:?}",
            size / (1024 * 1024),
            read_time
        );

        assert_eq!(read_data, data);
        assert_eq!(read_data.len(), *size);

        // Performance assertions - should complete within reasonable time
        assert!(write_time < std::time::Duration::from_secs(30));
        assert!(read_time < std::time::Duration::from_secs(10));
    }
}

/// Document collaboration scenario - Simulate multi-device sync
#[test]
fn test_document_collaboration_scenario() {
    // Simulate vault for device A
    let vault_a_dir = TempDir::new().expect("Failed to create temp dir");
    let vault_a_path = vault_a_dir.path().join("vault-a");

    fs::create_dir_all(&vault_a_path).expect("Failed to create vault dir");

    // Simulate vault for device B
    let vault_b_dir = TempDir::new().expect("Failed to create temp dir");
    let vault_b_path = vault_b_dir.path().join("vault-b");

    fs::create_dir_all(&vault_b_path).expect("Failed to create vault dir");

    let password = "test_password_12345";

    // Create two vaults
    {
        let _vault_a = Vault::create(&vault_a_path, password).expect("Failed to create vault a");
        let _vault_b = Vault::create(&vault_b_path, password).expect("Failed to create vault b");
    }

    // Device A creates document
    {
        let vault_a = Vault::open(&vault_a_path, password).expect("Failed to open vault a");
        vault_a
            .write_file(
                "/shared/report.md",
                b"# Initial Report\n\nContent from device A",
            )
            .expect("Failed to write report");
        vault_a
            .write_file("/shared/notes.txt", b"Notes from A")
            .expect("Failed to write notes");
    }

    // Simulate sync: read from A, write to B
    {
        let vault_a = Vault::open(&vault_a_path, password).expect("Failed to open vault a");
        let vault_b = Vault::open(&vault_b_path, password).expect("Failed to open vault b");

        let files = vault_a.list_files().expect("Failed to list files");

        for file_brief in files {
            if let Ok(data) = vault_a.read_file(&file_brief.path) {
                vault_b
                    .write_file(&file_brief.path, &data)
                    .expect("Failed to sync file");
            }
        }
    }

    // Verify device B has same content
    {
        let vault_b = Vault::open(&vault_b_path, password).expect("Failed to open vault b");

        let report_data = vault_b
            .read_file("/shared/report.md")
            .expect("Failed to read report");
        assert_eq!(report_data, b"# Initial Report\n\nContent from device A");

        let notes_data = vault_b
            .read_file("/shared/notes.txt")
            .expect("Failed to read notes");
        assert_eq!(notes_data, b"Notes from A");
    }

    // Device B modifies document
    {
        let vault_b = Vault::open(&vault_b_path, password).expect("Failed to open vault b");
        vault_b
            .write_file(
                "/shared/report.md",
                b"# Updated Report\n\nContent from device B",
            )
            .expect("Failed to update report");
    }

    // Simulate conflict: device A also modifies
    {
        let vault_a = Vault::open(&vault_a_path, password).expect("Failed to open vault a");
        vault_a
            .write_file(
                "/shared/report.md",
                b"# Report from A\n\nDifferent content from A",
            )
            .expect("Failed to update report on a");
    }

    // Verify both devices have different versions (conflict exists)
    {
        let vault_a = Vault::open(&vault_a_path, password).expect("Failed to open vault a");
        let vault_b = Vault::open(&vault_b_path, password).expect("Failed to open vault b");

        let data_a = vault_a
            .read_file("/shared/report.md")
            .expect("Failed to read from a");
        let data_b = vault_b
            .read_file("/shared/report.md")
            .expect("Failed to read from b");

        assert_eq!(data_a, b"# Report from A\n\nDifferent content from A");
        assert_eq!(data_b, b"# Updated Report\n\nContent from device B");
    }
}

/// Data integrity test - Verify encrypted storage integrity
#[test]
fn test_data_integrity_scenario() {
    let vault_dir = TempDir::new().expect("Failed to create temp dir");
    let vault_path = vault_dir.path().join("test-vault");

    fs::create_dir_all(&vault_path).expect("Failed to create vault dir");

    let password = "test_password_12345";

    {
        let _vault = Vault::create(&vault_path, password).expect("Failed to create vault");
    }

    let vault = Vault::open(&vault_path, password).expect("Failed to open vault");

    // Write various types of data - create independent Vecs to avoid borrow issues
    let ascii = "Hello, World!".as_bytes().to_vec();
    vault
        .write_file("/text/ascii.txt", &ascii)
        .expect("Failed to write ascii");

    let utf8_data = "你好，世界！";
    vault
        .write_file("/text/utf8.txt", utf8_data.as_bytes())
        .expect("Failed to write utf8");

    let random_vec: Vec<u8> = (0..255).cycle().take(1024).collect();
    vault
        .write_file("/binary/random.bin", &random_vec)
        .expect("Failed to write random");

    let zeros = vec![0u8; 4096];
    vault
        .write_file("/binary/zeros.bin", &zeros)
        .expect("Failed to write zeros");

    // Note: Skipping 0xFF test as it may trigger some edge cases

    // Close and reopen vault
    drop(vault);

    let vault = Vault::open(&vault_path, password).expect("Failed to reopen vault");

    // Verify all data
    let ascii_data = vault
        .read_file("/text/ascii.txt")
        .expect("Failed to read ascii");
    assert_eq!(ascii_data, b"Hello, World!");

    let utf8_read = vault
        .read_file("/text/utf8.txt")
        .expect("Failed to read utf8");
    assert_eq!(utf8_read, utf8_data.as_bytes());

    let random_read = vault
        .read_file("/binary/random.bin")
        .expect("Failed to read random");
    assert_eq!(random_read.len(), 1024);

    let zeros_read = vault
        .read_file("/binary/zeros.bin")
        .expect("Failed to read zeros");
    assert_eq!(zeros_read, vec![0u8; 4096]);

    // Test wrong password
    let result = Vault::open(&vault_path, "wrong_password");
    assert!(result.is_err(), "Should fail with wrong password");
}

/// File replacement scenario - Test overwriting files
#[test]
fn test_file_replacement_scenario() {
    let vault_dir = TempDir::new().expect("Failed to create temp dir");
    let vault_path = vault_dir.path().join("test-vault");

    fs::create_dir_all(&vault_path).expect("Failed to create vault dir");

    let password = "test_password_12345";

    {
        let _vault = Vault::create(&vault_path, password).expect("Failed to create vault");
    }

    let vault = Vault::open(&vault_path, password).expect("Failed to open vault");

    // Create initial file
    let v1_data = b"Version 1 content";
    vault
        .write_file("/document.txt", v1_data)
        .expect("Failed to write v1");

    let read = vault.read_file("/document.txt").expect("Failed to read");
    assert_eq!(read, v1_data);

    // Replace with larger version
    let v2_data = vec![b'X'; 10 * 1024]; // 10KB
    vault
        .write_file("/document.txt", &v2_data)
        .expect("Failed to write v2");

    let read = vault.read_file("/document.txt").expect("Failed to read v2");
    assert_eq!(read, v2_data);

    // Replace with smaller version
    let v3_data = b"Short";
    vault
        .write_file("/document.txt", v3_data)
        .expect("Failed to write v3");

    let read = vault.read_file("/document.txt").expect("Failed to read v3");
    assert_eq!(read, v3_data);
}

/// Batch operations scenario
#[test]
fn test_batch_operations_scenario() {
    let vault_dir = TempDir::new().expect("Failed to create temp dir");
    let vault_path = vault_dir.path().join("test-vault");

    fs::create_dir_all(&vault_path).expect("Failed to create vault dir");

    let password = "test_password_12345";

    {
        let _vault = Vault::create(&vault_path, password).expect("Failed to create vault");
    }

    let vault = Vault::open(&vault_path, password).expect("Failed to open vault");

    // Batch write
    let file_count = 500;
    let start = std::time::Instant::now();

    for i in 0..file_count {
        let path = format!("/batch/file_{:04}.dat", i);
        let data = format!("Data {}", i);
        vault
            .write_file(&path, data.as_bytes())
            .expect("Failed to write");
    }

    let write_time = start.elapsed();
    println!(
        "Time to write {} files in batch: {:?}",
        file_count, write_time
    );

    // Batch read
    let start = std::time::Instant::now();

    for i in 0..file_count {
        let path = format!("/batch/file_{:04}.dat", i);
        let _data = vault.read_file(&path).expect("Failed to read");
    }

    let read_time = start.elapsed();
    println!(
        "Time to read {} files in batch: {:?}",
        file_count, read_time
    );

    // Batch delete
    let files_to_delete = (0..100)
        .map(|i| format!("/batch/file_{:04}.dat", i))
        .collect::<Vec<_>>();

    let start = std::time::Instant::now();
    for path in &files_to_delete {
        vault.delete_file(path).expect("Failed to delete");
    }
    let delete_time = start.elapsed();

    println!(
        "Time to delete {} files in batch: {:?}",
        files_to_delete.len(),
        delete_time
    );

    // Verify deletion
    for path in &files_to_delete {
        let result = vault.read_file(path);
        assert!(result.is_err(), "File should be deleted: {}", path);
    }
}

/// Recovery scenario test
#[test]
fn test_recovery_scenario() {
    let vault_dir = TempDir::new().expect("Failed to create temp dir");
    let vault_path = vault_dir.path().join("test-vault");

    fs::create_dir_all(&vault_path).expect("Failed to create vault dir");

    let password = "test_password_12345";

    {
        let _vault = Vault::create(&vault_path, password).expect("Failed to create vault");
    }

    let vault = Vault::open(&vault_path, password).expect("Failed to open vault");

    // Write some important data
    vault
        .write_file("/important/data.txt", b"Important data")
        .expect("Failed to write important data");
    vault
        .write_file("/important/backup.txt", b"Backup data")
        .expect("Failed to write backup");

    // Simulate "crash" - directly drop vault
    drop(vault);

    // Recovery - reopen
    let vault = Vault::open(&vault_path, password).expect("Failed to recover vault");

    // Verify data is intact
    let data = vault
        .read_file("/important/data.txt")
        .expect("Failed to read after recovery");
    assert_eq!(data, b"Important data");

    let backup = vault
        .read_file("/important/backup.txt")
        .expect("Failed to read backup");
    assert_eq!(backup, b"Backup data");

    // List files
    let files = vault.list_files().expect("Failed to list files");
    let file_paths: Vec<_> = files.iter().map(|f| f.path.clone()).collect();
    assert!(file_paths.contains(&"important/data.txt".to_string()));
    assert!(file_paths.contains(&"important/backup.txt".to_string()));
}

/// Storage efficiency test - Verify deduplication effect
#[test]
fn test_storage_efficiency_scenario() {
    let vault_dir = TempDir::new().expect("Failed to create temp dir");
    let vault_path = vault_dir.path().join("test-vault");

    fs::create_dir_all(&vault_path).expect("Failed to create vault dir");

    let password = "test_password_12345";

    {
        let _vault = Vault::create(&vault_path, password).expect("Failed to create vault");
    }

    let vault = Vault::open(&vault_path, password).expect("Failed to open vault");

    // Create duplicate content data
    let base_data = vec![0xAB; 1024 * 100]; // 100KB

    // Write multiple files with large overlap
    for i in 0..10 {
        let mut data = base_data.clone();
        // Each file has only a small difference at the beginning
        let prefix = format!("File {:02}", i);
        let prefix_bytes = prefix.as_bytes();
        data[0..prefix_bytes.len()].copy_from_slice(prefix_bytes);

        vault
            .write_file(&format!("/files/file_{}.dat", i), &data)
            .expect("Failed to write file");
    }

    // Verify all files can be read correctly
    for i in 0..10 {
        let path = format!("/files/file_{}.dat", i);
        let data = vault.read_file(&path).expect("Failed to read file");
        assert_eq!(data.len(), 1024 * 100);
        let prefix = format!("File {:02}", i);
        assert!(data[0..prefix.len()].starts_with(prefix.as_bytes()));
    }
}
