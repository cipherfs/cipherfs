//! Test Suite 03: Search Tools Commands
//!
//! Tests file search, disk usage analysis, and file comparison tools.

use super::{TestVault, assert_output_contains, assert_success};

// ============================================================================
// Test: cipherfs find - Find files by pattern
// ============================================================================

#[test]
fn test_find_by_extension() {
    let vault = TestVault::new().unwrap();

    // Create test files with different extensions
    let _ = vault.run(&["write", "--path", "/doc1.pdf", "--content", "PDF 1"]);
    let _ = vault.run(&["write", "--path", "/doc2.pdf", "--content", "PDF 2"]);
    let _ = vault.run(&["write", "--path", "/readme.txt", "--content", "Text"]);

    let output = vault.run(&["find", "--pattern", "*.pdf"]).unwrap();

    assert_success(&output).unwrap();
    assert_output_contains(&output, "doc1.pdf").unwrap();
    assert_output_contains(&output, "doc2.pdf").unwrap();
    assert!(!String::from_utf8_lossy(&output.stdout).contains("readme.txt"));
}

#[test]
fn test_find_in_specific_path() {
    let vault = TestVault::new().unwrap();

    // Create files in different locations
    let _ = vault.run(&["write", "--path", "/docs/report.pdf", "--content", "Report"]);
    let _ = vault.run(&["write", "--path", "/photos/photo.jpg", "--content", "Photo"]);

    let output = vault
        .run(&["find", "--pattern", "*.pdf", "--path", "/docs"])
        .unwrap();

    assert_success(&output).unwrap();
    assert_output_contains(&output, "report").unwrap();
}

#[test]
fn test_find_with_prefix_pattern() {
    let vault = TestVault::new().unwrap();

    // Create files with common prefix
    let _ = vault.run(&["write", "--path", "/report1.pdf", "--content", "Report 1"]);
    let _ = vault.run(&["write", "--path", "/report2.pdf", "--content", "Report 2"]);
    let _ = vault.run(&["write", "--path", "/other.txt", "--content", "Other"]);

    let output = vault.run(&["find", "--pattern", "report*"]).unwrap();

    assert_success(&output).unwrap();
    assert_output_contains(&output, "report").unwrap();
}

#[test]
fn test_find_name_only() {
    let vault = TestVault::new().unwrap();

    let _ = vault.run(&["write", "--path", "/test.txt", "--content", "Content"]);

    let output = vault
        .run(&["find", "--pattern", "*.txt", "--name-only"])
        .unwrap();

    assert_success(&output).unwrap();
    // Should output only file names, not full paths
}

// ============================================================================
// Test: cipherfs du - Disk usage
// ============================================================================

#[test]
fn test_du_human_readable() {
    let vault = TestVault::new().unwrap();

    let _ = vault.run(&["write", "--path", "/file.txt", "--content", "Test content"]);

    let output = vault.run(&["du", "--human-readable"]).unwrap();

    assert_success(&output).unwrap();
    // Should show size in human-readable format (KB, MB, etc.)
}

#[test]
fn test_du_specific_path() {
    let vault = TestVault::new().unwrap();

    // Create nested structure
    let _ = vault.run(&[
        "write",
        "--path",
        "/docs/file1.txt",
        "--content",
        "Content 1",
    ]);
    let _ = vault.run(&[
        "write",
        "--path",
        "/docs/file2.txt",
        "--content",
        "Content 2",
    ]);

    let output = vault.run(&["du", "--path", "/docs"]).unwrap();

    assert_success(&output).unwrap();
}

#[test]
fn test_du_total_size() {
    let vault = TestVault::new().unwrap();

    // Create multiple files
    for i in 1..=3 {
        let _ = vault.run(&[
            "write",
            "--path",
            &format!("/file{}.txt", i),
            "--content",
            "Test content",
        ]);
    }

    let output = vault.run(&["du", "--total"]).unwrap();

    assert_success(&output).unwrap();
    assert_output_contains(&output, "Total size").unwrap();
}

// ============================================================================
// Test: cipherfs diff - Compare files
// ============================================================================

#[test]
fn test_diff_identical_files() {
    let vault = TestVault::new().unwrap();

    let content = "Same content";
    let _ = vault.run(&["write", "--path", "/file1.txt", "--content", content]);
    let _ = vault.run(&["write", "--path", "/file2.txt", "--content", content]);

    let output = vault
        .run(&["diff", "--source", "/file1.txt", "--target", "/file2.txt"])
        .unwrap();

    assert_success(&output).unwrap();
    // Should indicate files are identical
}

#[test]
fn test_diff_different_files() {
    let vault = TestVault::new().unwrap();

    let _ = vault.run(&["write", "--path", "/file1.txt", "--content", "Content A"]);
    let _ = vault.run(&["write", "--path", "/file2.txt", "--content", "Content B"]);

    let output = vault
        .run(&["diff", "--source", "/file1.txt", "--target", "/file2.txt"])
        .unwrap();

    assert_success(&output).unwrap();
    // Should show differences
}

// ============================================================================
// Test: Search performance
// ============================================================================

#[test]
fn test_find_with_many_files() {
    let vault = TestVault::new().unwrap();

    // Create many files
    for i in 0..50 {
        let _ = vault.run(&[
            "write",
            "--path",
            &format!("/file{:03}.txt", i),
            "--content",
            &format!("Content {}", i),
        ]);
    }

    let output = vault.run(&["find", "--pattern", "*.txt"]).unwrap();

    assert_success(&output).unwrap();
}

#[test]
fn test_du_with_deep_directory_structure() {
    let vault = TestVault::new().unwrap();

    // Create deep directory structure
    let _ = vault.run(&[
        "write",
        "--path",
        "/a/b/c/d/e/file.txt",
        "--content",
        "Deep file",
    ]);

    let output = vault.run(&["du"]).unwrap();

    assert_success(&output).unwrap();
}
