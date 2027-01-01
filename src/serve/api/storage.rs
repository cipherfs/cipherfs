//! Storage pools have no core implementation and cannot be configured through HTTP.

use crate::serve::error::AppError;

/// Reject the former in-memory pool listing rather than report invented capacity.
pub async fn get_storage_pools() -> Result<(), AppError> {
    Err(unsupported())
}

/// Reject pool registration without inspecting or writing arbitrary host paths.
pub async fn add_storage_pool() -> Result<(), AppError> {
    Err(unsupported())
}

/// Reject pool removal because the core has no registered external storage pools.
pub async fn remove_storage_pool() -> Result<(), AppError> {
    Err(unsupported())
}

fn unsupported() -> AppError {
    AppError::Unsupported("External storage pools are not supported by the vault core".into())
}
