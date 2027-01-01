//! Integration tests: File system operations

// Test code uses expect/unwrap intentionally - these are test assertions
#![allow(clippy::expect_used)]
#![allow(clippy::unwrap_used)]

use cipherfs::core::Vault;
use tempfile::TempDir;

/// Test vault creation and opening
#[test]
fn test_create_and_open_vault() {
    let dir = TempDir::new().unwrap();

    // Create
    let vault = Vault::create(dir.path(), "password123").unwrap();
    assert!(vault.info().unlocked);
    drop(vault);

    // Open
    let vault2 = Vault::open(dir.path(), "password123").unwrap();
    assert!(vault2.info().unlocked);
}

/// Test writing and reading files
#[test]
fn test_write_and_read_file() {
    let dir = TempDir::new().unwrap();
    // Using temp dir directly

    let vault = Vault::create(dir.path(), "password123").unwrap();

    // Write file
    vault.write_file("test.txt", b"Hello, World!").unwrap();

    // Read file
    let content = vault.read_file("test.txt").unwrap();
    assert_eq!(content, b"Hello, World!");
}

/// Test file existence checking
#[test]
fn test_file_exists() {
    let dir = TempDir::new().unwrap();
    // Using temp dir directly

    let vault = Vault::create(dir.path(), "password123").unwrap();

    // Newly created vault should have no files
    assert!(!vault.exists("test.txt").unwrap());

    // File should exist after writing
    vault.write_file("test.txt", b"content").unwrap();
    assert!(vault.exists("test.txt").unwrap());
}

/// Test listing all files
#[test]
fn test_list_files() {
    let dir = TempDir::new().unwrap();
    // Using temp dir directly

    let vault = Vault::create(dir.path(), "password123").unwrap();

    // Initially empty
    let files = vault.list_files().unwrap();
    assert!(files.is_empty());

    // Write multiple files
    vault.write_file("file1.txt", b"content1").unwrap();
    vault.write_file("file2.txt", b"content2").unwrap();
    vault.write_file("file3.txt", b"content3").unwrap();

    // List files
    let files = vault.list_files().unwrap();
    assert_eq!(files.len(), 3);
    let file_paths: Vec<_> = files.iter().map(|f| f.path.clone()).collect();
    assert!(file_paths.contains(&"file1.txt".to_string()));
    assert!(file_paths.contains(&"file2.txt".to_string()));
    assert!(file_paths.contains(&"file3.txt".to_string()));
}

/// Test listing files with prefix
#[test]
fn test_list_files_with_prefix() {
    let dir = TempDir::new().unwrap();
    // Using temp dir directly

    let vault = Vault::create(dir.path(), "password123").unwrap();

    // Write files at different paths
    vault.write_file("docs/readme.md", b"readme").unwrap();
    vault.write_file("docs/guide.md", b"guide").unwrap();
    vault.write_file("src/main.rs", b"main").unwrap();
    vault.write_file("src/lib.rs", b"lib").unwrap();
    vault.write_file("test.txt", b"test").unwrap();

    // List files with docs prefix
    let docs_files = vault.list_files_with_prefix("docs").unwrap();
    assert_eq!(docs_files.len(), 2);
    let docs_file_paths: Vec<_> = docs_files.iter().map(|f| f.path.clone()).collect();
    assert!(docs_file_paths.contains(&"docs/readme.md".to_string()));
    assert!(docs_file_paths.contains(&"docs/guide.md".to_string()));

    // List files with src prefix
    let src_files = vault.list_files_with_prefix("src").unwrap();
    assert_eq!(src_files.len(), 2);
    let src_file_paths: Vec<_> = src_files.iter().map(|f| f.path.clone()).collect();
    assert!(src_file_paths.contains(&"src/main.rs".to_string()));
    assert!(src_file_paths.contains(&"src/lib.rs".to_string()));
}

/// Test deleting files
#[test]
fn test_delete_file() {
    let dir = TempDir::new().unwrap();
    // Using temp dir directly

    let vault = Vault::create(dir.path(), "password123").unwrap();

    // Write file
    vault.write_file("test.txt", b"content").unwrap();
    assert!(vault.exists("test.txt").unwrap());

    // Delete file
    vault.delete_file("test.txt").unwrap();
    assert!(!vault.exists("test.txt").unwrap());
}

/// Test overwriting files
#[test]
fn test_overwrite_file() {
    let dir = TempDir::new().unwrap();
    // Using temp dir directly

    let vault = Vault::create(dir.path(), "password123").unwrap();

    // Write initial content
    vault.write_file("test.txt", b"original").unwrap();
    let content = vault.read_file("test.txt").unwrap();
    assert_eq!(content, b"original");

    // Overwrite with new content
    vault.write_file("test.txt", b"modified").unwrap();
    let content = vault.read_file("test.txt").unwrap();
    assert_eq!(content, b"modified");
}

/// Test large files
#[test]
fn test_large_file() {
    let dir = TempDir::new().unwrap();
    // Using temp dir directly

    let vault = Vault::create(dir.path(), "password123").unwrap();

    // Create 5MB data
    let large_data = vec![0u8; 5 * 1024 * 1024];

    // Write large file
    vault.write_file("large.bin", &large_data).unwrap();

    // Read and verify
    let content = vault.read_file("large.bin").unwrap();
    assert_eq!(content.len(), large_data.len());
    assert_eq!(content, large_data);
}

/// Test reading and writing multiple files
#[test]
fn test_multiple_files() {
    let dir = TempDir::new().unwrap();
    // Using temp dir directly

    let vault = Vault::create(dir.path(), "password123").unwrap();

    // Write multiple files
    for i in 0..10 {
        let content = format!("File content {}", i);
        vault
            .write_file(&format!("file{}.txt", i), content.as_bytes())
            .unwrap();
    }

    // Read and verify all files
    for i in 0..10 {
        let expected = format!("File content {}", i);
        let content = vault.read_file(&format!("file{}.txt", i)).unwrap();
        assert_eq!(content, expected.as_bytes());
    }

    // Verify file count
    let files = vault.list_files().unwrap();
    assert_eq!(files.len(), 10);
}

/// Test wrong password
#[test]
fn test_wrong_password() {
    let dir = TempDir::new().unwrap();
    // Using temp dir directly

    // Create with correct password
    Vault::create(dir.path(), "correct_password").unwrap();

    // Should fail with wrong password
    let result = Vault::open(dir.path(), "wrong_password");
    assert!(result.is_err());
}

/// Test data persistence after reopening vault
#[test]
fn test_data_persistence() {
    let dir = TempDir::new().unwrap();
    // Using temp dir directly

    {
        // Create and write data
        let vault = Vault::create(dir.path(), "password123").unwrap();
        vault
            .write_file("persistent.txt", b"This data persists")
            .unwrap();
    }

    {
        // Reopen and read data
        let vault = Vault::open(dir.path(), "password123").unwrap();
        let content = vault.read_file("persistent.txt").unwrap();
        assert_eq!(content, b"This data persists");

        let files = vault.list_files().unwrap();
        assert_eq!(files.len(), 1);
        let file_paths: Vec<_> = files.iter().map(|f| f.path.clone()).collect();
        assert!(file_paths.contains(&"persistent.txt".to_string()));
    }
}

/// Test special character file paths
#[test]
fn test_special_characters_in_path() {
    let dir = TempDir::new().unwrap();
    // Using temp dir directly

    let vault = Vault::create(dir.path(), "password123").unwrap();

    // Test paths with special characters
    let paths = vec![
        "path/with/slashes.txt",
        "path-with-dashes.txt",
        "path_with_underscores.txt",
        "path.with.dots.txt",
        "path with spaces.txt",
    ];

    for path in &paths {
        vault.write_file(path, path.as_bytes()).unwrap();
    }

    // Verify all files can be read
    for path in &paths {
        let content = vault.read_file(path).unwrap();
        assert_eq!(content, path.as_bytes());
    }

    // Verify all files are in the list
    let files = vault.list_files().unwrap();
    assert_eq!(files.len(), paths.len());
    let file_paths: Vec<_> = files.iter().map(|f| f.path.clone()).collect();
    for path in &paths {
        assert!(file_paths.contains(&path.to_string()));
    }
}

/// Test empty files
#[test]
fn test_empty_file() {
    let dir = TempDir::new().unwrap();
    // Using temp dir directly

    let vault = Vault::create(dir.path(), "password123").unwrap();

    // Write empty file
    vault.write_file("empty.txt", b"").unwrap();

    // Read empty file
    let content = vault.read_file("empty.txt").unwrap();
    assert_eq!(content.len(), 0);
    assert!(content.is_empty());
}

/// Test binary data
#[test]
fn test_binary_data() {
    let dir = TempDir::new().unwrap();
    // Using temp dir directly

    let vault = Vault::create(dir.path(), "password123").unwrap();

    // Create binary data with all possible byte values
    let binary_data: Vec<u8> = (0..=255).collect();

    // Write binary data
    vault.write_file("binary.bin", &binary_data).unwrap();

    // Read and verify
    let content = vault.read_file("binary.bin").unwrap();
    assert_eq!(content.len(), 256);
    assert_eq!(content, binary_data);
}

/// Test vault info
#[test]
fn test_vault_info() {
    let dir = TempDir::new().unwrap();
    // Using temp dir directly

    let vault = Vault::create(dir.path(), "password123").unwrap();

    let info = vault.info();
    assert!(info.unlocked);
    assert_eq!(info.path, dir.path());
    assert!(!info.version.is_empty());
}

/// Test UTF-8 file paths
#[test]
fn test_utf8_paths() {
    let dir = TempDir::new().unwrap();
    // Using temp dir directly

    let vault = Vault::create(dir.path(), "password123").unwrap();

    // Test UTF-8 paths
    let paths = vec![
        "文件.txt",
        "ディレクトリ/ファイル.txt",
        "파일/한글.txt",
        "file/with/emoji/😀.txt",
    ];

    for path in &paths {
        vault.write_file(path, path.as_bytes()).unwrap();
        let content = vault.read_file(path).unwrap();
        assert_eq!(content, path.as_bytes());
    }

    let files = vault.list_files().unwrap();
    assert_eq!(files.len(), paths.len());
}
