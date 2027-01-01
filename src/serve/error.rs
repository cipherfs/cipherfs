//! # Error types for CipherFS Web API
//!
//! This module defines error types used throughout the web API.

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::json;
use std::fmt;

/// Application error type
#[derive(Debug)]
pub enum AppError {
    /// A completed operation with an unmet domain requirement.
    Outcome(cipherfs::diagnostics::OutcomeError),
    /// Authentication/authorization errors
    /// Unauthorized access - invalid or missing authentication
    Unauthorized(String),
    /// Forbidden - insufficient permissions
    Forbidden(String),

    /// Client errors
    /// Bad request - invalid input
    BadRequest(String),
    /// Resource not found
    NotFound(String),
    /// The logical entry exists but its contents have no available source.
    ContentUnavailable,
    /// An admitted anchor let go of every pack that held the contents.
    ContentExpired,
    /// This owner is running with its vault key material cleared.
    Sealed,
    /// The staging disk is at its reserve and no holder is taking packs.
    StorageFull,
    /// Durable audit intent or completion was unavailable; known commits survive.
    AuditUnavailable(Box<cipherfs::core::audit::AuditFailure>),
    /// Conflict - resource already exists or state conflict
    Conflict(String),

    /// A requested operation has no implementation.
    Unsupported(String),

    /// Server errors
    /// Internal server error
    Internal(String),
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        if let Self::AuditUnavailable(failure) = &self {
            let receipt = failure.committed.as_ref().and_then(|commit| {
                Some(cipherfs::core::WriteReceipt {
                    file: commit.file_id?,
                    version: commit.version_id?,
                    local_only: commit.local_only?,
                })
            });
            let mut event = cipherfs::diagnostics::error(
                "AUDIT_UNAVAILABLE",
                "Access audit persistence unavailable",
                false,
            )
            .into_value();
            event["error"]["details"] = json!(failure);
            event["error"]["receipt"] = json!(receipt);
            return (StatusCode::SERVICE_UNAVAILABLE, Json(event)).into_response();
        }
        let (status, error_code, message) = match self {
            Self::Outcome(error) => {
                return (StatusCode::CONFLICT, Json(error.event())).into_response();
            }
            AppError::Unauthorized(msg) => (StatusCode::UNAUTHORIZED, "UNAUTHORIZED", msg),
            AppError::Forbidden(msg) => (StatusCode::FORBIDDEN, "FORBIDDEN", msg),
            AppError::BadRequest(msg) => (StatusCode::BAD_REQUEST, "INVALID_REQUEST", msg),
            AppError::NotFound(msg) => (StatusCode::NOT_FOUND, "NOT_FOUND", msg),
            AppError::ContentUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "CONTENT_UNAVAILABLE",
                "File content is temporarily unavailable".into(),
            ),
            AppError::ContentExpired => (
                StatusCode::GONE,
                "CONTENT_EXPIRED",
                "File content has expired".into(),
            ),
            AppError::AuditUnavailable(_) => (
                StatusCode::SERVICE_UNAVAILABLE,
                "AUDIT_UNAVAILABLE",
                "Access audit persistence unavailable".into(),
            ),
            AppError::Sealed => (
                StatusCode::SERVICE_UNAVAILABLE,
                "SEALED",
                "Vault is sealed".into(),
            ),
            AppError::StorageFull => (
                StatusCode::INSUFFICIENT_STORAGE,
                "STORAGE_FULL",
                "Storage full: the staging disk is at its free-space reserve".into(),
            ),
            AppError::Conflict(msg) => (StatusCode::CONFLICT, "CONFLICT", msg),
            AppError::Unsupported(msg) => (StatusCode::NOT_IMPLEMENTED, "UNSUPPORTED", msg),
            AppError::Internal(msg) => (StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", msg),
        };

        let body = Json(cipherfs::diagnostics::error(error_code, &message, false).into_value());
        (status, body).into_response()
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Outcome(error) => fmt::Display::fmt(error, f),
            AppError::Unauthorized(msg) => write!(f, "Unauthorized: {}", msg),
            AppError::Forbidden(msg) => write!(f, "Forbidden: {}", msg),
            AppError::BadRequest(msg) => write!(f, "Bad Request: {}", msg),
            AppError::NotFound(msg) => write!(f, "Not Found: {}", msg),
            AppError::ContentUnavailable => write!(f, "File content is temporarily unavailable"),
            AppError::ContentExpired => write!(f, "File content has expired"),
            AppError::Sealed => write!(f, "Vault is sealed"),
            AppError::StorageFull => write!(f, "Storage full"),
            AppError::AuditUnavailable(_) => write!(f, "Access audit persistence unavailable"),
            AppError::Conflict(msg) => write!(f, "Conflict: {}", msg),
            AppError::Unsupported(msg) => write!(f, "Unsupported: {}", msg),
            AppError::Internal(msg) => write!(f, "Internal Error: {}", msg),
        }
    }
}

impl std::error::Error for AppError {}

// Convert from other error types
impl From<anyhow::Error> for AppError {
    fn from(err: anyhow::Error) -> Self {
        AppError::Internal(err.to_string())
    }
}

impl From<cipherfs::core::Error> for AppError {
    fn from(err: cipherfs::core::Error) -> Self {
        if let cipherfs::core::Error::AuditUnavailable(failure) = err {
            return Self::AuditUnavailable(failure);
        }
        match &err {
            cipherfs::core::Error::ContentUnavailable => AppError::ContentUnavailable,
            cipherfs::core::Error::ContentExpired => AppError::ContentExpired,
            cipherfs::core::Error::Sealed => AppError::Sealed,
            cipherfs::core::Error::StorageFull => AppError::StorageFull,
            cipherfs::core::Error::NotFound(_) => {
                AppError::NotFound("Resource not found".to_string())
            }
            cipherfs::core::Error::AlreadyExists(_) => {
                AppError::Conflict("Resource already exists".to_string())
            }
            cipherfs::core::Error::InvalidPassword => {
                AppError::Unauthorized("Invalid password".to_string())
            }
            cipherfs::core::Error::InvalidPath(_) => {
                AppError::BadRequest("Invalid vault path".into())
            }
            cipherfs::core::Error::ConflictError(message) => AppError::Conflict(message.clone()),
            cipherfs::core::Error::InvalidConfig(message) => AppError::BadRequest(message.clone()),
            cipherfs::core::Error::OriginalContributionTooLarge { .. } => {
                AppError::BadRequest(err.to_string())
            }
            cipherfs::core::Error::Locked(_) | cipherfs::core::Error::Owned(_) => {
                AppError::Unauthorized("Vault is locked".into())
            }
            cipherfs::core::Error::IsDirectory => {
                AppError::Conflict("The path is a directory".into())
            }
            cipherfs::core::Error::NotDirectory => {
                AppError::Conflict("The path is not a directory".into())
            }
            cipherfs::core::Error::DirectoryNotEmpty => {
                AppError::Conflict("The directory is not empty".into())
            }
            cipherfs::core::Error::Unsupported(_) => {
                AppError::Unsupported("The requested vault operation is not supported".into())
            }
            cipherfs::core::Error::UnsupportedFormat { .. }
            | cipherfs::core::Error::UnsupportedContentScheme(_) => {
                AppError::Unsupported(err.to_string())
            }
            _ => AppError::Internal(err.to_string()),
        }
    }
}
