//! Error type definitions
//!
//! Unified definition of all error types in CipherFS.

/// CipherFS result type
pub type Result<T> = std::result::Result<T, Error>;

pub(in crate::core) const EXPORT_LAYOUT_COLLISION_PREFIX: &str =
    "Plaintext export requires both a file and a directory at ";

fn invalid_path_display(detail: &str) -> &'static str {
    // Existing InvalidPath payloads mix private paths and descriptive text.
    // Preserve this fixed diagnosis without formatting any caller-controlled bytes.
    if detail.starts_with(EXPORT_LAYOUT_COLLISION_PREFIX) {
        "Invalid path: plaintext export requires both a file and a directory"
    } else {
        "Invalid path"
    }
}

/// CipherFS error type
///
/// Covers all possible error scenarios in the encrypted file system.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A local original would exceed the checkpoint contribution limit.
    #[error(
        "Device {device} record {record_ordinal} encodes to {encoded_bytes} bytes in a checkpoint contribution, exceeding the {limit_bytes}-byte limit"
    )]
    OriginalContributionTooLarge {
        /// Author of the original record.
        device: crate::core::index::DeviceId,
        /// Zero-based position within the prospective segment.
        record_ordinal: u32,
        /// Complete encoded contribution size.
        encoded_bytes: usize,
        /// Inclusive size limit.
        limit_bytes: usize,
    },

    /// A required audit barrier failed; known business commitment remains available.
    #[error("{0}")]
    AuditUnavailable(Box<crate::core::audit::AuditFailure>),

    /// File not found
    #[error("File not found")]
    NotFound(String),

    /// The index is available, but no connected source holds the requested content.
    #[error("File content is unavailable from local cache and connected clients")]
    ContentUnavailable,

    /// Every remaining copy of a unit uses a content scheme this build does
    /// not open. The content is intact; a newer version of CipherFS reads it.
    #[error(
        "File content uses content scheme {0}, which this version does not open. Upgrade this device to read it"
    )]
    UnsupportedContentScheme(u32),

    /// Every pack that held a unit of the version is let go by an admitted anchor.
    #[error("File content has expired: an admitted anchor lets go of every pack that held it")]
    ContentExpired,

    /// File already exists
    #[error("File already exists")]
    AlreadyExists(String),

    /// A file operation addressed a directory.
    #[error("Entry is a directory")]
    IsDirectory,

    /// A directory operation or ancestor addressed a regular file.
    #[error("Entry is not a directory")]
    NotDirectory,

    /// Removing or replacing a directory would discard children.
    #[error("Directory is not empty")]
    DirectoryNotEmpty,

    /// Invalid password
    #[error("Invalid password")]
    InvalidPassword,

    /// The owner is running but this vault generation has no live keys.
    #[error("Vault is sealed")]
    Sealed,

    /// Data corrupted
    #[error("Data corrupted: {0}")]
    Corrupted(String),

    /// Logical artifact budget exceeded
    #[error("Logical artifact budget exceeded: {0}")]
    BudgetExceeded(String),

    /// Storage full
    #[error("Storage full")]
    StorageFull,

    /// Network error
    #[error("Network error: {0}")]
    NetworkError(String),

    /// Sync conflict
    #[error("Sync conflict: {0}")]
    ConflictError(String),

    /// Version not found
    #[error("Version not found: {0}")]
    VersionNotFound(String),

    /// Invalid path
    #[error("{}", invalid_path_display(.0))]
    InvalidPath(String),

    /// IO error
    #[error("IO error")]
    Io(#[from] std::io::Error),

    /// Database error
    #[error("Database error: {0}")]
    DatabaseError(String),

    /// Encryption error
    #[error("Encryption error: {0}")]
    EncryptionError(String),

    /// Decryption error
    #[error("Decryption error: {0}")]
    DecryptionError(String),

    /// Key derivation error
    #[error("Key derivation error: {0}")]
    KeyDerivationError(String),

    /// Chunking error
    #[error("Chunking error: {0}")]
    ChunkingError(String),

    /// Checksum mismatch
    #[error("Checksum mismatch: expected {expected}, found {found}")]
    ChecksumMismatch {
        /// Expected checksum
        expected: String,
        /// Actual checksum
        found: String,
    },

    /// Invalid configuration
    #[error("Invalid configuration: {0}")]
    InvalidConfig(String),

    /// Unsupported operation
    #[error("Unsupported operation: {0}")]
    Unsupported(String),

    /// A completely authenticated object requires a newer wire format.
    #[error(
        "Unsupported authenticated wire format {format} (this device supports up to {supported}). Upgrade all devices to resume synchronization"
    )]
    UnsupportedFormat {
        /// Format carried by the verified original header.
        format: u32,
        /// Highest wire format implemented by this reader.
        supported: u32,
    },

    /// Timeout
    #[error("Operation timed out: {0}")]
    Timeout(String),

    /// Aborted
    #[error("Operation aborted")]
    Aborted,

    /// Permission denied
    #[error("Permission denied: {0}")]
    PermissionDenied(String),

    /// Locked
    #[error("Locked: {0}")]
    Locked(String),

    /// Another process owns the vault; its private local API may be available.
    #[error("Locked: {0}")]
    Owned(crate::core::owner::OwnerInfo),

    /// Other error
    #[error("Error: {0}")]
    Other(String),
}

impl Error {
    /// Stable diagnostic identifier, independent of the display text.
    pub fn diagnostic_code(&self) -> &'static str {
        use crate::core::Error as Core;
        match self {
            Core::NotFound(_) => "not_found",
            Core::AlreadyExists(_) => "already_exists",
            Core::Locked(_) | Core::Owned(_) => "locked",
            Core::Sealed => "sealed",
            Core::AuditUnavailable(_) => "audit_unavailable",
            Core::InvalidPassword => "invalid_password",
            Core::Io(_) => "io",
            Core::Corrupted(_) => "corrupted",
            Core::StorageFull => "storage_full",
            Core::NetworkError(_) => "network",
            Core::ConflictError(_) => "conflict",
            Core::VersionNotFound(_) => "version_not_found",
            Core::InvalidPath(_) => "invalid_path",
            Core::DatabaseError(_) => "database",
            Core::EncryptionError(_) => "encryption",
            Core::DecryptionError(_) => "decryption",
            Core::KeyDerivationError(_) => "key_derivation",
            Core::ChunkingError(_) => "chunking",
            Core::ChecksumMismatch { .. } => "checksum_mismatch",
            Core::InvalidConfig(_) => "invalid_config",
            Core::Unsupported(_) | Core::UnsupportedFormat { .. } => "unsupported",
            Core::Timeout(_) => "timeout",
            Core::Aborted => "aborted",
            Core::PermissionDenied(_) => "permission_denied",
            Core::IsDirectory => "is_directory",
            Core::NotDirectory => "not_directory",
            Core::DirectoryNotEmpty => "directory_not_empty",
            Core::ContentExpired => "content_expired",
            Core::ContentUnavailable => "content_unavailable",
            Core::BudgetExceeded(_) => "budget_exceeded",
            _ => "other",
        }
    }

    /// Discovery information when another process owns this vault.
    pub fn owner_info(&self) -> Option<&crate::core::owner::OwnerInfo> {
        match self {
            Self::Owned(owner) => Some(owner),
            _ => None,
        }
    }

    /// Create a file not found error
    pub fn not_found(path: impl AsRef<str>) -> Self {
        Self::NotFound(path.as_ref().to_string())
    }

    /// Create an already exists error
    pub fn already_exists(path: impl AsRef<str>) -> Self {
        Self::AlreadyExists(path.as_ref().to_string())
    }

    /// Create an invalid path error
    pub fn invalid_path(path: impl AsRef<str>) -> Self {
        Self::InvalidPath(path.as_ref().to_string())
    }

    /// Create an encryption error
    pub fn encryption(msg: impl AsRef<str>) -> Self {
        Self::EncryptionError(msg.as_ref().to_string())
    }

    /// Create a decryption error
    pub fn decryption(msg: impl AsRef<str>) -> Self {
        Self::DecryptionError(msg.as_ref().to_string())
    }

    /// Create a database error
    pub fn database(msg: impl AsRef<str>) -> Self {
        Self::DatabaseError(msg.as_ref().to_string())
    }

    /// Create a chunking error
    pub fn chunking(msg: impl AsRef<str>) -> Self {
        Self::ChunkingError(msg.as_ref().to_string())
    }

    /// Create an IO error
    pub fn io(msg: impl AsRef<str>) -> Self {
        Self::Other(msg.as_ref().to_string())
    }

    /// Unsupported algorithm (shortcut)
    pub fn unsupported_algorithm() -> Self {
        Self::Unsupported("Unsupported algorithm".to_string())
    }
}

// Convert from redb error
impl From<redb::Error> for Error {
    fn from(err: redb::Error) -> Self {
        Self::DatabaseError(err.to_string())
    }
}

// Convert from redb TransactionError
impl From<redb::TransactionError> for Error {
    fn from(err: redb::TransactionError) -> Self {
        Self::DatabaseError(err.to_string())
    }
}

// Convert from redb StorageError
impl From<redb::StorageError> for Error {
    fn from(err: redb::StorageError) -> Self {
        Self::DatabaseError(err.to_string())
    }
}

#[cfg(unix)]
impl From<rustix::io::Errno> for Error {
    fn from(error: rustix::io::Errno) -> Self {
        Self::Io(error.into())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn test_error_display() {
        let err = Error::not_found("/test.txt");
        assert_eq!(err.to_string(), "File not found");
    }

    #[test]
    fn test_invalid_password() {
        let err = Error::InvalidPassword;
        assert_eq!(err.to_string(), "Invalid password");
    }

    #[test]
    fn test_checksum_mismatch() {
        let err = Error::ChecksumMismatch {
            expected: "abc123".to_string(),
            found: "def456".to_string(),
        };
        assert!(err.to_string().contains("abc123"));
        assert!(err.to_string().contains("def456"));
    }
}
