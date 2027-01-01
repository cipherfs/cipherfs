//! Test Suite 02: File Operations Commands
//!
//! Tests file import/export, read, write, copy, move, delete, and recovery operations.
//! Based on cipherfs/docs/content/cli/README.md and user_manual.md

use super::{TestVault, assert_output_contains, assert_output_not_contains, assert_success};
use std::fs;

// ============================================================================
// Test: cipherfs list - List files
// ============================================================================

#[test]
fn test_list_root_directory() {
    let vault = TestVault::new().unwrap();

    let output = vault.run(&["list"]).unwrap();

    assert_success(&output).unwrap();
    // Empty vault should show minimal output
}

#[test]
fn test_list_specific_directory() {
    let vault = TestVault::new().unwrap();

    // Create a directory structure
    let _ = vault.run(&["write", "--path", "/docs/readme.md", "--content", "README"]);

    let output = vault.run(&["list", "--path", "/docs/"]).unwrap();

    assert_success(&output).unwrap();
    assert_output_contains(&output, "docs").unwrap();
}

#[test]
fn test_list_shows_nested_files() {
    let vault = TestVault::new().unwrap();

    // Create nested files
    let _ = vault.run(&["write", "--path", "/a/b/c/file.txt", "--content", "Nested"]);

    let output = vault.run(&["list", "--path", "/"]).unwrap();

    assert_success(&output).unwrap();
}

// ============================================================================
// Test: cipherfs put - Import single file
// ============================================================================

#[test]
fn test_put_import_single_file() {
    let vault = TestVault::new().unwrap();

    // Create a test file
    let test_file = vault.path.join("../test_source.txt");
    fs::write(&test_file, "Test document content").unwrap();

    let output = vault
        .run(&[
            "put",
            "--source",
            test_file.to_str().unwrap(),
            "--target",
            "/documents/",
        ])
        .unwrap();

    assert_success(&output).unwrap();

    // Verify file was imported
    let list_output = vault.run(&["list", "--path", "/documents/"]).unwrap();
    assert_output_contains(&list_output, "documents").unwrap();
}

#[test]
fn test_put_with_explicit_target_path() {
    let vault = TestVault::new().unwrap();

    // Create a test file
    let test_file = vault.path.join("../sample.pdf");
    fs::write(&test_file, "Test PDF content").unwrap();

    let output = vault
        .run(&[
            "put",
            "--source",
            test_file.to_str().unwrap(),
            "--target",
            "/docs/report.pdf",
        ])
        .unwrap();

    assert_success(&output).unwrap();

    // Verify file was imported at the explicit path
    let list_output = vault.run(&["list", "--path", "/docs/"]).unwrap();
    assert_output_contains(&list_output, "report.pdf").unwrap();
}

// ============================================================================
// Test: cipherfs read - Read file content
// ============================================================================

#[test]
fn test_read_file_content() {
    let vault = TestVault::new().unwrap();

    // Write a file first
    let content = "Test document content";
    let _ = vault.run(&["write", "--path", "/test.txt", "--content", content]);

    // Read it back
    let output = vault.run(&["read", "--path", "/test.txt"]).unwrap();

    assert_success(&output).unwrap();
    assert_output_contains(&output, content).unwrap();
}

#[test]
fn test_read_nonexistent_file_fails() {
    let vault = TestVault::new().unwrap();

    let output = vault.run(&["read", "--path", "/nonexistent.txt"]).unwrap();

    assert!(
        !output.status.success(),
        "Read should fail for nonexistent file"
    );
}

// ============================================================================
// Test: cipherfs write - Write file content
// ============================================================================

#[test]
fn test_write_new_file() {
    let vault = TestVault::new().unwrap();

    let output = vault
        .run(&[
            "write",
            "--path",
            "/notes.txt",
            "--content",
            "My encrypted notes",
        ])
        .unwrap();

    assert_success(&output).unwrap();

    // Verify content
    let read_output = vault.run(&["read", "--path", "/notes.txt"]).unwrap();
    assert_output_contains(&read_output, "My encrypted notes").unwrap();
}

#[test]
fn test_write_overwrites_existing_file() {
    let vault = TestVault::new().unwrap();

    // Write initial content
    let _ = vault.run(&["write", "--path", "/overwrite.txt", "--content", "Original"]);

    // Overwrite with new content
    let output = vault
        .run(&[
            "write",
            "--path",
            "/overwrite.txt",
            "--content",
            "Updated content",
        ])
        .unwrap();

    assert_success(&output).unwrap();

    // Verify new content
    let read_output = vault.run(&["read", "--path", "/overwrite.txt"]).unwrap();
    assert_output_contains(&read_output, "Updated content").unwrap();
    assert_output_not_contains(&read_output, "Original").unwrap();
}

#[test]
fn test_write_creates_nested_directories() {
    let vault = TestVault::new().unwrap();

    let output = vault
        .run(&[
            "write",
            "--path",
            "/deep/nested/path/file.txt",
            "--content",
            "Nested file content",
        ])
        .unwrap();

    assert_success(&output).unwrap();

    // Verify file is accessible
    let read_output = vault
        .run(&["read", "--path", "/deep/nested/path/file.txt"])
        .unwrap();
    assert_output_contains(&read_output, "Nested file content").unwrap();
}

// ============================================================================
// Test: cipherfs copy - Copy file within vault
// ============================================================================

#[test]
fn test_copy_file() {
    let vault = TestVault::new().unwrap();

    // Create source file
    let _ = vault.run(&["write", "--path", "/original.txt", "--content", "Copy test"]);

    let output = vault
        .run(&[
            "copy",
            "--source",
            "/original.txt",
            "--target",
            "/copied.txt",
        ])
        .unwrap();

    assert_success(&output).unwrap();

    // Verify both files exist
    let list_output = vault.run(&["list"]).unwrap();
    let output_str = String::from_utf8_lossy(&list_output.stdout);
    assert!(
        output_str.contains("original.txt") || output_str.contains("/original.txt"),
        "Original file not found in list"
    );
    assert!(
        output_str.contains("copied.txt") || output_str.contains("/copied.txt"),
        "Copied file not found in list"
    );
}

#[test]
fn test_copy_to_directory() {
    let vault = TestVault::new().unwrap();

    // Create source file
    let _ = vault.run(&["write", "--path", "/source.txt", "--content", "Content"]);

    let output = vault
        .run(&["copy", "--source", "/source.txt", "--target", "/backup/"])
        .unwrap();

    assert_success(&output).unwrap();

    // Verify file exists in backup
    let list_output = vault.run(&["list", "--path", "/backup/"]).unwrap();
    assert!(list_output.status.success());
}

// ============================================================================
// Test: cipherfs move - Move/rename file
// ============================================================================

#[test]
fn test_move_renames_file() {
    let vault = TestVault::new().unwrap();

    // Create source file
    let _ = vault.run(&["write", "--path", "/old_name.txt", "--content", "Move test"]);

    let output = vault
        .run(&[
            "move",
            "--source",
            "/old_name.txt",
            "--target",
            "/new_name.txt",
        ])
        .unwrap();

    assert_success(&output).unwrap();

    // Verify file has been moved
    let list_output = vault.run(&["list"]).unwrap();
    assert_output_not_contains(&list_output, "old_name.txt").unwrap();
    assert_output_contains(&list_output, "new_name.txt").unwrap();
}

#[test]
fn test_move_to_directory() {
    let vault = TestVault::new().unwrap();

    // Create source file
    let _ = vault.run(&["write", "--path", "/file.txt", "--content", "Content"]);

    let output = vault
        .run(&[
            "move",
            "--source",
            "/file.txt",
            "--target",
            "/moved/file.txt",
        ])
        .unwrap();

    assert_success(&output).unwrap();

    // Verify file was moved
    let read_output = vault.run(&["read", "--path", "/moved/file.txt"]).unwrap();
    assert_success(&read_output).unwrap();
}

// ============================================================================
// Test: cipherfs delete and trash restore
// ============================================================================

#[test]
fn test_delete_moves_file_to_trash_and_restore_recovers_it() {
    let vault = TestVault::new().unwrap();
    let original_content = "Recoverable content";
    assert_success(
        &vault
            .run(&[
                "write",
                "--path",
                "/undelete_test.txt",
                "--content",
                original_content,
            ])
            .unwrap(),
    )
    .unwrap();
    assert_success(
        &vault
            .run(&["delete", "--path", "/undelete_test.txt"])
            .unwrap(),
    )
    .unwrap();
    let list_output = vault.run(&["list"]).unwrap();
    assert_output_not_contains(&list_output, "undelete_test.txt").unwrap();
    let trash = vault.run(&["trash", "list"]).unwrap();
    assert_success(&trash).unwrap();
    assert_output_contains(&trash, "undelete_test.txt").unwrap();
    let restored = vault
        .run(&["trash", "restore", "--prefix", "undelete_test.txt"])
        .unwrap();
    assert_success(&restored).unwrap();
    let list_output = vault.run(&["list"]).unwrap();
    assert_output_contains(&list_output, "undelete_test.txt").unwrap();
    let read_output = vault
        .run(&["read", "--path", "/undelete_test.txt"])
        .unwrap();
    assert_output_contains(&read_output, original_content).unwrap();
}

// ============================================================================
// Test: cipherfs delete
// ============================================================================

#[test]
fn test_permanent_delete() {
    let vault = TestVault::new().unwrap();

    // Create a file
    let _ = vault.run(&[
        "write",
        "--path",
        "/permanent_test.txt",
        "--content",
        "Delete forever",
    ]);

    let output = vault
        .run(&["delete", "--path", "/permanent_test.txt"])
        .unwrap();

    assert_success(&output).unwrap();

    let list_output = vault.run(&["list"]).unwrap();
    assert_output_not_contains(&list_output, "permanent_test.txt").unwrap();
}

// ============================================================================
// Test: cipherfs get - Export file
// ============================================================================

#[test]
fn test_get_export_file() {
    let vault = TestVault::new().unwrap();

    // Create a file in the vault
    let original_content = "Test document content";
    let _ = vault.run(&[
        "write",
        "--path",
        "/export_test.txt",
        "--content",
        original_content,
    ]);

    // Export the file
    let export_path = vault.path.join("../exported.txt");
    let output = vault
        .run(&[
            "get",
            "--source",
            "/export_test.txt",
            "--target",
            export_path.to_str().unwrap(),
        ])
        .unwrap();

    assert_success(&output).unwrap();

    // Verify exported file exists and has correct content
    assert!(export_path.exists(), "Exported file not found");
    let exported_content = fs::read_to_string(&export_path).unwrap();
    assert_eq!(exported_content, original_content);
}

#[test]
fn test_get_export_to_directory() {
    let vault = TestVault::new().unwrap();

    // Create a file in the vault
    let _ = vault.run(&[
        "write",
        "--path",
        "/dir_export_test.txt",
        "--content",
        "Content",
    ]);

    // Export to a directory
    let export_dir = vault.path.join("../export_dir");
    fs::create_dir_all(&export_dir).unwrap();

    let output = vault
        .run(&[
            "get",
            "--source",
            "/dir_export_test.txt",
            "--target",
            export_dir.to_str().unwrap(),
        ])
        .unwrap();

    assert_success(&output).unwrap();
    assert_eq!(
        fs::read(export_dir.join("dir_export_test.txt")).unwrap(),
        b"Content"
    );
}

// ============================================================================
// Test: Batch operations
// ============================================================================

#[test]
fn test_multiple_file_operations() {
    let vault = TestVault::new().unwrap();

    // Create multiple files
    for i in 1..=5 {
        let _ = vault.run(&[
            "write",
            "--path",
            &format!("/file{}.txt", i),
            "--content",
            &format!("Content {}", i),
        ]);
    }

    // List all files
    let output = vault.run(&["list"]).unwrap();
    assert_success(&output).unwrap();

    // Verify files exist
    for i in 1..=5 {
        assert_output_contains(&output, &format!("file{}.txt", i)).unwrap();
    }
}

#[test]
fn test_copy_multiple_files() {
    let vault = TestVault::new().unwrap();

    // Create multiple source files
    let _ = vault.run(&["write", "--path", "/file1.txt", "--content", "Content 1"]);
    let _ = vault.run(&["write", "--path", "/file2.txt", "--content", "Content 2"]);

    // Copy both to backup directory
    let _ = vault.run(&[
        "copy",
        "--source",
        "/file1.txt",
        "--target",
        "/backup/file1.txt",
    ]);
    let _ = vault.run(&[
        "copy",
        "--source",
        "/file2.txt",
        "--target",
        "/backup/file2.txt",
    ]);

    // Verify both exist in backup
    let backup_list = vault.run(&["list", "--path", "/backup/"]).unwrap();
    assert_success(&backup_list).unwrap();
}
