//! # Test Helper Utilities
//!
//! Provides commonly used helper functions for testing.
//!
//! Note: These functions internally use unwrap, but this is acceptable
//! because they are restricted to the test helper module with #[allow] attributes.

#[cfg(test)]
use tempfile::TempDir;

/// Helper function to create temporary directory in tests
#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub fn test_temp_dir() -> TempDir {
    TempDir::new().unwrap()
}

/// Helper function to create temporary directory and return path
#[cfg(test)]
#[allow(deprecated)] // tempfile::into_path is deprecated but still functional
pub fn test_temp_path() -> std::path::PathBuf {
    test_temp_dir().into_path()
}

/// Helper function to create vault in tests
#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub fn test_create_vault(path: &std::path::Path, password: &str) -> crate::core::Vault {
    std::fs::create_dir_all(path).unwrap();
    crate::core::Vault::create(path, password).unwrap()
}

/// Helper function to execute potentially failing operations in tests
#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub fn test_unwrap<T>(result: Result<T, Box<dyn std::error::Error>>) -> T {
    result.unwrap()
}

/// Helper function to handle Option in tests
#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub fn test_unwrap_opt<T>(opt: Option<T>) -> T {
    opt.unwrap()
}
