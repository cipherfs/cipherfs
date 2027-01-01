//! Blocking application facade over one encrypted vault.
//!
//! Language bindings and embedded applications call this crate from their own
//! threads. One small tokio runtime owned by this crate runs the asynchronous
//! client and its background synchronizer; every method blocks the caller
//! until the operation completes. Configuration and reports are plain serde
//! structs, so a binding can pass them across its boundary as JSON unchanged.
//!
//! File and directory operations go to the core vault; sync lifecycle goes to
//! [`cipherfs::sync::SyncedVault`]. Mutations wake the synchronizer.

#![forbid(unsafe_code)]

mod logging;
pub use logging::with_binding_logs;
mod objects;
pub use objects::{ObjectInfo, ObjectWriteReceipt};

pub use cipherfs::core as cipherfs_core;
pub use cipherfs::core::LocalArtifactOptions as ClientOptions;
pub use cipherfs::core::storage::{
    CredentialReference, StoreConfig, StoreLocation, UnlockSourceInfo,
};
pub use cipherfs::core::{
    Attribute, ContentType, EntryInfo, EntryKind, FileBrief, Publish, Role, StoreId,
};
pub use cipherfs::sync as cipherfs_sync;
#[cfg(feature = "webdav")]
pub use cipherfs::sync::WebDavCredentials;
pub use cipherfs::sync::credentials::{CredentialError, CredentialProvider, S3Credentials};
pub use cipherfs::sync::{SyncedVault, SyncedVaultError};

use cipherfs::core::{RecoveryKey, Vault};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::{Arc, OnceLock};
use tokio::runtime::Runtime;
use zeroize::Zeroizing;

/// A facade operation failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The vault, its storage or its synchronizer reported an error.
    #[error(transparent)]
    Vault(#[from] SyncedVaultError),
    /// An argument was invalid before any vault operation ran.
    #[error("{0}")]
    InvalidArgument(String),
    /// The shared runtime is unavailable or was entered from one of its own threads.
    #[error("runtime error: {0}")]
    Runtime(String),
}

impl Error {
    /// Whitelisted audit failure as JSON for language adapters, absent for other errors.
    pub fn audit_failure_json(&self) -> Option<String> {
        self.audit_failure()
            .and_then(|failure| serde_json::to_string(failure).ok())
    }
    /// Structured audit failure, including only an operation identity and proven commit receipt.
    pub fn audit_failure(&self) -> Option<&cipherfs::core::audit::AuditFailure> {
        match self {
            Self::Vault(SyncedVaultError::Core(cipherfs::core::Error::AuditUnavailable(
                failure,
            ))) => Some(failure),
            _ => None,
        }
    }
}

impl From<cipherfs::core::Error> for Error {
    fn from(error: cipherfs::core::Error) -> Self {
        Error::Vault(SyncedVaultError::Core(error))
    }
}

impl From<CredentialError> for Error {
    fn from(error: CredentialError) -> Self {
        Error::Vault(SyncedVaultError::from(error))
    }
}

/// Result of a facade operation.
pub type Result<T> = std::result::Result<T, Error>;

/// Stable numeric error classes for bindings. The numbers are part of the C ABI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum ErrorCode {
    Success = 0,
    NotFound = 1,
    AlreadyExists = 2,
    Locked = 3,
    InvalidPassword = 4,
    Io = 5,
    Corrupted = 6,
    StorageFull = 7,
    Network = 8,
    Conflict = 9,
    VersionNotFound = 10,
    InvalidPath = 11,
    Database = 12,
    Encryption = 13,
    Decryption = 14,
    KeyDerivation = 15,
    Chunking = 16,
    ChecksumMismatch = 17,
    InvalidConfig = 18,
    Unsupported = 19,
    Timeout = 20,
    Aborted = 21,
    PermissionDenied = 22,
    IsDirectory = 23,
    NotDirectory = 24,
    DirectoryNotEmpty = 25,
    Closed = 26,
    SyncNotEnabled = 27,
    SyncAlreadyEnabled = 28,
    WorkerStopped = 29,
    Runtime = 30,
    Sealed = 31,
    AuditUnavailable = 32,
    Other = 999,
}

impl Error {
    /// Strict AFDATA v1 event for bindings. Keep the numeric ABI class available.
    pub fn diagnostic_event_json(&self) -> String {
        let class = self.code();
        let code = match self {
            Self::Vault(SyncedVaultError::Core(error)) => error.diagnostic_code(),
            _ => match class {
                ErrorCode::Network => "network",
                ErrorCode::Closed => "closed",
                ErrorCode::InvalidConfig => "invalid_config",
                ErrorCode::Runtime => "runtime",
                ErrorCode::SyncNotEnabled => "sync_not_enabled",
                ErrorCode::SyncAlreadyEnabled => "sync_already_enabled",
                ErrorCode::WorkerStopped => "worker_stopped",
                _ => "other",
            },
        };
        let mut event = cipherfs::diagnostics::error(code, &self.to_string(), false).into_value();
        event["error"]["abi_code"] = (class as u32).into();
        event.to_string()
    }

    /// Safe diagnostic for language bindings and application logs.
    pub fn diagnostic_message(&self) -> String {
        agent_first_data::redact_urls_in_text(&self.to_string())
    }

    /// The numeric class of this error.
    pub fn code(&self) -> ErrorCode {
        use cipherfs::core::Error as Core;
        match self {
            Error::InvalidArgument(_) => ErrorCode::InvalidConfig,
            Error::Runtime(_) => ErrorCode::Runtime,
            Error::Vault(SyncedVaultError::Closed) => ErrorCode::Closed,
            Error::Vault(SyncedVaultError::Credentials(error))
            | Error::Vault(SyncedVaultError::Store(cipherfs::sync::SyncEngineError::Transport(
                cipherfs::sync::ObjectStoreError::Credential(error),
            )))
            | Error::Vault(SyncedVaultError::Sync(cipherfs::sync::P2pSyncError::Store(
                cipherfs::sync::ObjectStoreError::Credential(error),
            )))
            | Error::Vault(SyncedVaultError::Sync(cipherfs::sync::P2pSyncError::Engine(
                cipherfs::sync::SyncEngineError::Transport(
                    cipherfs::sync::ObjectStoreError::Credential(error),
                ),
            ))) => match error {
                CredentialError::Missing
                | CredentialError::Unavailable
                | CredentialError::Expired => ErrorCode::Network,
                CredentialError::Invalid => ErrorCode::InvalidConfig,
                CredentialError::Cancelled => ErrorCode::Closed,
            },
            Error::Vault(SyncedVaultError::SyncNotEnabled) => ErrorCode::SyncNotEnabled,
            Error::Vault(SyncedVaultError::SyncAlreadyEnabled) => ErrorCode::SyncAlreadyEnabled,
            Error::Vault(SyncedVaultError::WorkerStopped) => ErrorCode::WorkerStopped,
            Error::Vault(SyncedVaultError::Sync(_)) | Error::Vault(SyncedVaultError::Store(_)) => {
                ErrorCode::Network
            }
            Error::Vault(SyncedVaultError::Core(core)) => match core {
                Core::NotFound(_) => ErrorCode::NotFound,
                Core::AlreadyExists(_) => ErrorCode::AlreadyExists,
                Core::Locked(_) | Core::Owned(_) => ErrorCode::Locked,
                Core::Sealed => ErrorCode::Sealed,
                Core::AuditUnavailable(_) => ErrorCode::AuditUnavailable,
                Core::InvalidPassword => ErrorCode::InvalidPassword,
                Core::Io(_) => ErrorCode::Io,
                Core::Corrupted(_) => ErrorCode::Corrupted,
                Core::StorageFull => ErrorCode::StorageFull,
                Core::NetworkError(_) => ErrorCode::Network,
                Core::ConflictError(_) => ErrorCode::Conflict,
                Core::VersionNotFound(_) => ErrorCode::VersionNotFound,
                Core::InvalidPath(_) => ErrorCode::InvalidPath,
                Core::DatabaseError(_) => ErrorCode::Database,
                Core::EncryptionError(_) => ErrorCode::Encryption,
                Core::DecryptionError(_) => ErrorCode::Decryption,
                Core::KeyDerivationError(_) => ErrorCode::KeyDerivation,
                Core::ChunkingError(_) => ErrorCode::Chunking,
                Core::ChecksumMismatch { .. } => ErrorCode::ChecksumMismatch,
                Core::InvalidConfig(_) => ErrorCode::InvalidConfig,
                Core::Unsupported(_) | Core::UnsupportedFormat { .. } => ErrorCode::Unsupported,
                Core::Timeout(_) => ErrorCode::Timeout,
                Core::Aborted => ErrorCode::Aborted,
                Core::PermissionDenied(_) => ErrorCode::PermissionDenied,
                Core::IsDirectory => ErrorCode::IsDirectory,
                Core::NotDirectory => ErrorCode::NotDirectory,
                Core::DirectoryNotEmpty => ErrorCode::DirectoryNotEmpty,
                _ => ErrorCode::Other,
            },
        }
    }
}

/// The runtime shared by every client in this process: two worker threads,
/// created on first use.
fn runtime() -> Result<&'static Runtime> {
    static RUNTIME: OnceLock<std::result::Result<Runtime, String>> = OnceLock::new();
    match RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("cipherfs-api")
            .on_thread_start(logging::start_worker)
            .enable_all()
            .build()
            .map_err(|error| error.to_string())
    }) {
        Ok(runtime) => Ok(runtime),
        Err(message) => Err(Error::Runtime(message.clone())),
    }
}

/// Run a future to completion on the shared runtime from a foreign thread.
fn block<F: Future>(future: F) -> Result<F::Output> {
    if tokio::runtime::Handle::try_current().is_ok() {
        return Err(Error::Runtime(
            "facade calls must not run on an async runtime thread".into(),
        ));
    }
    Ok(runtime()?.block_on(future))
}

/// Vault metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultInfo {
    pub path: String,
    pub version: String,
    pub unlocked: bool,
    pub algorithm: String,
    pub hash_algorithm: String,
}

/// The binding-facing name of a role: "full" or "partial".
pub fn role_name(role: Role) -> &'static str {
    match role {
        Role::Full => "full",
        Role::Partial => "partial",
    }
}

/// Parse a role name as `role_name` writes it.
pub fn parse_role(name: &str) -> Result<Role> {
    match name {
        "full" => Ok(Role::Full),
        "partial" => Ok(Role::Partial),
        _ => Err(Error::InvalidArgument(
            "Role must be \"full\" or \"partial\"".into(),
        )),
    }
}

mod role_text {
    use super::Role;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(role: &Role, serializer: S) -> Result<S::Ok, S::Error> {
        super::role_name(*role).serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Role, D::Error> {
        let name = String::deserialize(deserializer)?;
        super::parse_role(&name).map_err(serde::de::Error::custom)
    }
}

fn parse_store_identity(id: &str) -> Result<StoreId> {
    cipherfs::core::normalize_id_input(id)
        .parse()
        .map_err(|_| Error::InvalidArgument("a store identity must be a 16-byte base32 ID".into()))
}

/// One configured store.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreInfo {
    /// Exact 16-byte identity in canonical lower-case base32.
    pub id: String,
    pub location: StoreLocation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<CredentialReference>,
}

/// A member device as this device knows it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInfo {
    /// Canonical Ed25519 public identity.
    pub device: String,
    pub name: String,
    /// "full" or "partial" in JSON.
    #[serde(with = "role_text")]
    pub role: Role,
    pub is_self: bool,
    pub revoked: bool,
    pub recovery_pending: bool,
    pub accepted_through_seq: Option<u64>,
    #[serde(rename = "last_sync_epoch_ms")]
    pub last_sync_ms: Option<u64>,
}

/// Status of one P2P peer route.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerStatus {
    pub node_id: String,
    pub successful_sync_count: u64,
    pub is_syncing: bool,
    pub last_error: Option<String>,
}

/// Status of one configured store loop.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreStatus {
    pub name: String,
    pub successful_sync_count: u64,
    pub last_sync_epoch_s: Option<u64>,
    pub is_syncing: bool,
    #[serde(rename = "waiting_for_content_segments_count")]
    pub waiting_for_content_segments: u64,
    /// Objects written to the store that its provider has not confirmed.
    pub unconfirmed_uploads_count: u64,
    pub unconfirmed_uploads_size_bytes: u64,
    pub oldest_unconfirmed_upload_age_ms: Option<u64>,
    pub last_error: Option<String>,
}

/// Background synchronization status.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SyncStatus {
    pub enabled: bool,
    pub peers: Vec<PeerStatus>,
    pub stores: Vec<StoreStatus>,
}

/// What `enable_sync` connected.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SyncStart {
    /// Store labels taken into the background set.
    pub stores: Vec<String>,
    /// Saved peer routes handed to the synchronizer.
    #[serde(rename = "peers_count")]
    pub peers: usize,
}

/// One unlocked vault with optional background synchronization.
///
/// `Client` is `Send + Sync`; a binding may share it between threads. Streaming
/// callbacks run on the calling thread.
pub struct Client {
    audit_entry: cipherfs::core::audit::AuditEntryPoint,
    vault: SyncedVault,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Client").finish_non_exhaustive()
    }
}

impl Client {
    /// Select the trusted local adapter used by an embedding shell or binding.
    /// This changes attribution and effective entry policy, never authentication assurance.
    pub fn with_audit_entry(mut self, entry: cipherfs::core::audit::AuditEntryPoint) -> Self {
        self.audit_entry = entry;
        self
    }
    /// Acquire an existing owner's lease without loading keys or credentials.
    pub fn open_sealed(path: &Path) -> Result<Self> {
        let current = cipherfs::core::audit::AuditContext::current();
        let context = if current.entry_point() == cipherfs::core::audit::AuditEntryPoint::Core {
            cipherfs::core::audit::AuditContext::local(cipherfs::core::audit::AuditEntryPoint::Rust)
        } else {
            current
        };
        context.run(|| {
            let path = path.to_path_buf();
            let vault = block(async move {
                tokio::task::spawn_blocking(move || Vault::open_sealed(path))
                    .await
                    .map_err(|_| Error::Runtime("Sealed open worker failed".into()))?
                    .map_err(Error::from)
            })??;
            Ok(Self {
                audit_entry: cipherfs::core::audit::AuditEntryPoint::Rust,
                vault: SyncedVault::new_with_credential_provider(
                    vault,
                    Arc::new(cipherfs::sync::MemoryCredentialProvider::new()),
                    cipherfs::core::LogicalArtifactLimits::default(),
                ),
            })
        })
    }

    /// Revoke synchronization and credentials, drain accepted I/O, then wipe keys.
    pub fn seal(&self) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            block(self.vault.seal())??;
            Ok(())
        })
    }

    pub fn is_sealed(&self) -> Result<bool> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(self.vault.is_sealed()?))
    }

    /// Old credential contexts remain revoked. Configure a fresh provider after
    /// unsealing; this operation never silently switches a custom provider to ENV.
    pub fn unseal(&self, password: &str) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            block(self.vault.unseal_with_password(
                password,
                Arc::new(cipherfs::sync::MemoryCredentialProvider::new()),
            ))??;
            Ok(())
        })
    }

    pub fn unseal_with_unlock_key(&self, source_id: &str, key: &[u8]) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            let key = Zeroizing::new(<[u8; 32]>::try_from(key).map_err(|_| {
                Error::InvalidArgument("Unlock key must contain exactly 32 bytes".into())
            })?);
            block(self.vault.unseal_with_unlock_key(
                source_id,
                &key,
                Arc::new(cipherfs::sync::MemoryCredentialProvider::new()),
            ))??;
            Ok(())
        })
    }

    /// None disables the policy; zero is rejected rather than treated as a unit.
    pub fn set_idle_timeout(&self, timeout_ms: Option<u64>) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            block(async {
                self.vault
                    .set_idle_timeout(timeout_ms.map(std::time::Duration::from_millis))
            })??;
            Ok(())
        })
    }

    pub fn unlock_sources(&self) -> Result<Vec<UnlockSourceInfo>> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(self.core()?.unlock_sources()?))
    }

    pub fn add_unlock_key_source(&self, source_id: &str, key: &[u8]) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            let key = Zeroizing::new(<[u8; 32]>::try_from(key).map_err(|_| {
                Error::InvalidArgument("Unlock key must contain exactly 32 bytes".into())
            })?);
            self.core()?.add_unlock_key_source(source_id, &key)?;
            Ok(())
        })
    }

    pub fn remove_unlock_source(&self, source_id: &str) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            self.core()?.remove_unlock_source(source_id)?;
            Ok(())
        })
    }

    /// Bounded JSON map of named non-secret source definitions. File sources must
    /// remain outside this vault. Replacing definitions revokes old lookups.
    pub fn set_secret_sources_json(&self, config_json: &str) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            if config_json.len() > 1024 * 1024 {
                return Err(Error::InvalidArgument(
                    "Secret source configuration exceeds its size limit".into(),
                ));
            }
            let definitions = serde_json::from_str(config_json).map_err(|_| {
                Error::InvalidArgument("Invalid secret source configuration".into())
            })?;
            let registry = cipherfs::sync::credential_sources::SecretSourceRegistry::from_config(
                &definitions,
                &[self.core()?.info().path],
            )
            .map_err(|_| Error::InvalidArgument("Invalid secret source configuration".into()))?;
            self.set_credential_provider(Arc::new(
                cipherfs::sync::credential_sources::ReferencedCredentialProvider::new(Arc::new(
                    registry,
                )),
            ))
        })
    }

    /// Create a new vault at `path`.
    pub fn create(path: &Path, password: &str) -> Result<Self> {
        let current = cipherfs::core::audit::AuditContext::current();
        let context = if current.entry_point() == cipherfs::core::audit::AuditEntryPoint::Core {
            cipherfs::core::audit::AuditContext::local(cipherfs::core::audit::AuditEntryPoint::Rust)
        } else {
            current
        };
        context.run(|| {
            let vault = block(SyncedVault::create(path, password))??;
            Ok(Self {
                vault,
                audit_entry: cipherfs::core::audit::AuditEntryPoint::Rust,
            })
        })
    }

    /// Open an existing vault.
    pub fn open(path: &Path, password: &str) -> Result<Self> {
        let current = cipherfs::core::audit::AuditContext::current();
        let context = if current.entry_point() == cipherfs::core::audit::AuditEntryPoint::Core {
            cipherfs::core::audit::AuditContext::local(cipherfs::core::audit::AuditEntryPoint::Rust)
        } else {
            current
        };
        context.run(|| {
            let vault = block(SyncedVault::open(path, password))??;
            Ok(Self {
                vault,
                audit_entry: cipherfs::core::audit::AuditEntryPoint::Rust,
            })
        })
    }

    /// Create with a bounded application provider (no implicit ENV fallback)
    /// and immutable local options.
    pub fn create_with_credential_provider(
        path: &Path,
        password: &str,
        provider: Arc<dyn CredentialProvider>,
        options: ClientOptions,
    ) -> Result<Self> {
        let current = cipherfs::core::audit::AuditContext::current();
        let context = if current.entry_point() == cipherfs::core::audit::AuditEntryPoint::Core {
            cipherfs::core::audit::AuditContext::local(cipherfs::core::audit::AuditEntryPoint::Rust)
        } else {
            current
        };
        context.run(|| {
            let vault = block(SyncedVault::create_with_credential_provider(
                path,
                password,
                provider,
                options.logical_limits(),
            ))??;
            Ok(Self {
                vault,
                audit_entry: cipherfs::core::audit::AuditEntryPoint::Rust,
            })
        })
    }

    /// Open with a bounded application provider (no implicit ENV fallback)
    /// and immutable local options.
    pub fn open_with_credential_provider(
        path: &Path,
        password: &str,
        provider: Arc<dyn CredentialProvider>,
        options: ClientOptions,
    ) -> Result<Self> {
        let current = cipherfs::core::audit::AuditContext::current();
        let context = if current.entry_point() == cipherfs::core::audit::AuditEntryPoint::Core {
            cipherfs::core::audit::AuditContext::local(cipherfs::core::audit::AuditEntryPoint::Rust)
        } else {
            current
        };
        context.run(|| {
            let vault = block(SyncedVault::open_with_credential_provider(
                path,
                password,
                provider,
                options.logical_limits(),
            ))??;
            Ok(Self {
                vault,
                audit_entry: cipherfs::core::audit::AuditEntryPoint::Rust,
            })
        })
    }

    /// Replace a forgotten password with the recovery key, then open the vault.
    pub fn reset_password_with_recovery_key(
        path: &Path,
        recovery_key: &str,
        new_password: &str,
    ) -> Result<Self> {
        let current = cipherfs::core::audit::AuditContext::current();
        let context = if current.entry_point() == cipherfs::core::audit::AuditEntryPoint::Core {
            cipherfs::core::audit::AuditContext::local(cipherfs::core::audit::AuditEntryPoint::Rust)
        } else {
            current
        };
        context.run(|| {
            Self::reset_password_with_recovery_key_and_options(
                path,
                recovery_key,
                new_password,
                ClientOptions::default(),
            )
        })
    }

    /// Recovery authority is verified off the executor before returning a new
    /// owner with one custom provider context. Runtime reentry is rejected before
    /// the reset can mutate the local password wrap. Options apply only to the
    /// new owner; an existing active owner is never changed.
    pub fn reset_password_with_recovery_key_and_credential_provider(
        path: &Path,
        recovery_key: &str,
        new_password: &str,
        provider: Arc<dyn CredentialProvider>,
        options: ClientOptions,
    ) -> Result<Self> {
        let current = cipherfs::core::audit::AuditContext::current();
        let context = if current.entry_point() == cipherfs::core::audit::AuditEntryPoint::Core {
            cipherfs::core::audit::AuditContext::local(cipherfs::core::audit::AuditEntryPoint::Rust)
        } else {
            current
        };
        context.run(|| {
            let path = path.to_path_buf();
            let recovery_key_secret = agent_first_data::secret::SecretString::new(recovery_key);
            let new_password_secret = agent_first_data::secret::SecretString::new(new_password);
            let vault = block(async move {
                tokio::task::spawn_blocking(
                    move || -> std::result::Result<SyncedVault, SyncedVaultError> {
                        let key = RecoveryKey::parse(recovery_key_secret.expose_secret())?;
                        let vault = Vault::reset_password_with_recovery_key(
                            path,
                            &key,
                            new_password_secret.expose_secret(),
                        )?;
                        Ok(SyncedVault::new_with_credential_provider(
                            vault,
                            provider,
                            options.logical_limits(),
                        ))
                    },
                )
                .await
                .map_err(|_| SyncedVaultError::WorkerStopped)?
            })??;
            Ok(Self {
                vault,
                audit_entry: cipherfs::core::audit::AuditEntryPoint::Rust,
            })
        })
    }

    /// Create with immutable local options and the ENV provider.
    pub fn create_with_options(
        path: &Path,
        password: &str,
        options: ClientOptions,
    ) -> Result<Self> {
        let current = cipherfs::core::audit::AuditContext::current();
        let context = if current.entry_point() == cipherfs::core::audit::AuditEntryPoint::Core {
            cipherfs::core::audit::AuditContext::local(cipherfs::core::audit::AuditEntryPoint::Rust)
        } else {
            current
        };
        context.run(|| {
            Self::create_with_credential_provider(
                path,
                password,
                Arc::new(cipherfs::sync::EnvironmentCredentialProvider),
                options,
            )
        })
    }

    /// Open with immutable local options and the ENV provider.
    pub fn open_with_options(path: &Path, password: &str, options: ClientOptions) -> Result<Self> {
        let current = cipherfs::core::audit::AuditContext::current();
        let context = if current.entry_point() == cipherfs::core::audit::AuditEntryPoint::Core {
            cipherfs::core::audit::AuditContext::local(cipherfs::core::audit::AuditEntryPoint::Rust)
        } else {
            current
        };
        context.run(|| {
            Self::open_with_credential_provider(
                path,
                password,
                Arc::new(cipherfs::sync::EnvironmentCredentialProvider),
                options,
            )
        })
    }

    /// Reset with the ENV provider, selecting options only for the new owner.
    pub fn reset_password_with_recovery_key_and_options(
        path: &Path,
        recovery_key: &str,
        new_password: &str,
        options: ClientOptions,
    ) -> Result<Self> {
        let current = cipherfs::core::audit::AuditContext::current();
        let context = if current.entry_point() == cipherfs::core::audit::AuditEntryPoint::Core {
            cipherfs::core::audit::AuditContext::local(cipherfs::core::audit::AuditEntryPoint::Rust)
        } else {
            current
        };
        context.run(|| {
            Self::reset_password_with_recovery_key_and_credential_provider(
                path,
                recovery_key,
                new_password,
                Arc::new(cipherfs::sync::credentials::EnvironmentCredentialProvider),
                options,
            )
        })
    }

    /// Full store recovery join; one context survives into later owned sources.
    pub fn join_with_recovery_key_and_options(
        path: &Path,
        password: &str,
        name: &str,
        init_info: &cipherfs::core::vault::InitInfo,
        recovery_key: &str,
        options: ClientOptions,
    ) -> Result<Self> {
        let current = cipherfs::core::audit::AuditContext::current();
        let context = if current.entry_point() == cipherfs::core::audit::AuditEntryPoint::Core {
            cipherfs::core::audit::AuditContext::local(cipherfs::core::audit::AuditEntryPoint::Rust)
        } else {
            current
        };
        context.run(|| {
            Self::join_with_recovery_key_with_credential_provider(
                path,
                password,
                name,
                init_info,
                recovery_key,
                Arc::new(cipherfs::sync::EnvironmentCredentialProvider),
                options,
            )
        })
    }

    /// Full store recovery join with one application provider context.
    pub fn join_with_recovery_key_with_credential_provider(
        path: &Path,
        password: &str,
        name: &str,
        init_info: &cipherfs::core::vault::InitInfo,
        recovery_key: &str,
        provider: Arc<dyn CredentialProvider>,
        options: ClientOptions,
    ) -> Result<Self> {
        let current = cipherfs::core::audit::AuditContext::current();
        let context = if current.entry_point() == cipherfs::core::audit::AuditEntryPoint::Core {
            cipherfs::core::audit::AuditContext::local(cipherfs::core::audit::AuditEntryPoint::Rust)
        } else {
            current
        };
        context.run(|| {
            let path = path.to_path_buf();
            let name = name.to_owned();
            let init_info = init_info.clone();
            let password_secret = agent_first_data::secret::SecretString::new(password);
            let recovery_secret = agent_first_data::secret::SecretString::new(recovery_key);
            let vault = block(async move {
                let key = RecoveryKey::parse(recovery_secret.expose_secret())?;
                SyncedVault::join_with_recovery_key_with_credential_provider(
                    path,
                    password_secret.expose_secret(),
                    name,
                    init_info,
                    key,
                    provider,
                    options.logical_limits(),
                )
                .await
            })??;
            Ok(Self {
                vault,
                audit_entry: cipherfs::core::audit::AuditEntryPoint::Rust,
            })
        })
    }

    /// Public values only, returned through the same runtime/closed boundary.
    pub fn options(&self) -> Result<ClientOptions> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            Ok(block(async {
                self.vault.artifact_limits().map(ClientOptions::with_limits)
            })??)
        })
    }

    /// Stop synchronization and close the vault.
    pub fn close(self) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            block(self.vault.close())??;
            Ok(())
        })
    }

    /// Replace the runtime fallback provider and wake exchange/content retries.
    /// This facade entry also rejects synchronous calls from a runtime thread.
    pub fn set_credential_provider(&self, provider: Arc<dyn CredentialProvider>) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            block(async { self.vault.set_credential_provider(provider) })??;
            Ok(())
        })
    }

    /// Transient owned credentials for a configured S3 StoreId and its current
    /// complete location. Values never enter StoreInfo or persistent settings.
    pub fn set_s3_credentials(&self, store_id: &str, credentials: S3Credentials) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            block(async {
                let store_id = parse_store_identity(store_id)?;
                self.vault
                    .set_s3_credentials(store_id, credentials)
                    .await
                    .map_err(Error::from)
            })??;
            Ok(())
        })
    }

    /// Clear one configured S3 override, retaining the application fallback.
    pub fn clear_s3_credentials(&self, store_id: &str) -> Result<bool> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            Ok(block(async {
                let store_id = parse_store_identity(store_id)?;
                self.vault
                    .clear_s3_credentials(store_id)
                    .await
                    .map_err(Error::from)
            })??)
        })
    }

    /// Clear all owned transient overrides, including removed-store entries.
    pub fn clear_s3_credentials_all(&self) -> Result<usize> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(block(self.vault.clear_s3_credentials_all())??))
    }

    fn core(&self) -> Result<Arc<Vault>> {
        Ok(self.vault.core()?)
    }

    fn changed(&self) {
        self.vault.notify_change();
    }

    /// Effective device-local audit policy.
    pub fn audit_config(&self) -> Result<cipherfs::core::audit::AuditConfig> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(self.core()?.audit_config()?))
    }
    /// Persist an audited policy change before applying it.
    pub fn set_audit_config(&self, config: cipherfs::core::audit::AuditConfig) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(self.core()?.set_audit_config(config)?))
    }
    /// Local durability, backlog, loss and publication health.
    pub fn audit_status(&self) -> Result<cipherfs::core::audit::AuditStatus> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(self.core()?.audit_status()?))
    }
    /// Query verified file or device views from configured stores and this owner.
    pub fn query_audit(
        &self,
        query: cipherfs::core::audit::AuditQuery,
    ) -> Result<cipherfs::core::audit::AuditQueryPage> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(block(self.vault.query_audit(query))??))
    }
    /// Continue a verified local query snapshot.
    pub fn query_audit_page(
        &self,
        cursor: cipherfs::core::audit::AuditQueryCursor,
        limit_count: usize,
    ) -> Result<cipherfs::core::audit::AuditQueryPage> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(self.core()?.query_audit_page(cursor, limit_count)?))
    }

    /// Explicit independent audit cleanup; the backend enforces deletion permission.
    pub fn cleanup_audit(
        &self,
        store_id: &str,
        device_id: &str,
        limit_count: usize,
    ) -> Result<cipherfs::sync::AuditCleanupReport> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            let store_id = parse_store_identity(store_id)?;
            let device_id = cipherfs::core::normalize_id_input(device_id).parse()?;
            Ok(block(self.vault.cleanup_audit(
                store_id,
                device_id,
                limit_count,
            ))??)
        })
    }
    /// Create the recovery key once for a vault without one; show it to the user.
    pub fn set_up_recovery_key(&self) -> Result<agent_first_data::secret::SecretString> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            let core = self.core()?;
            let key = core.set_up_recovery_key()?;
            // Returning the text is the last point this process sees the secret.
            core.confirm_recovery_key_delivered(&key)?;
            Ok(key.to_text())
        })
    }

    pub fn has_recovery_key(&self) -> Result<bool> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(self.core()?.has_recovery_key()?))
    }

    pub fn info(&self) -> Result<VaultInfo> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            let info = self.core()?.info();
            Ok(VaultInfo {
                path: info.path.display().to_string(),
                version: info.version.to_string(),
                unlocked: info.unlocked,
                algorithm: format!("{:?}", info.algorithm),
                hash_algorithm: format!("{:?}", info.hash_algorithm),
            })
        })
    }

    // Files

    pub fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(self.core()?.read_file(path)?))
    }

    /// Read a byte range clipped at EOF; only the intersecting units are decrypted.
    pub fn read_range(&self, path: &str, offset_bytes: u64, length_bytes: u64) -> Result<Vec<u8>> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(self.core()?.read_range(path, offset_bytes, length_bytes)?))
    }

    /// Stream a whole file into `writer`; returns the byte count.
    pub fn read_to_writer<W: Write>(&self, path: &str, writer: W) -> Result<u64> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(self.core()?.read_to_writer(path, writer)?))
    }

    /// Stream a byte range into `writer`; returns the byte count.
    pub fn read_range_to_writer<W: Write>(
        &self,
        path: &str,
        offset_bytes: u64,
        length_bytes: u64,
        writer: W,
    ) -> Result<u64> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            Ok(self
                .core()?
                .read_range_to_writer(path, offset_bytes, length_bytes, writer)?)
        })
    }

    /// Write a file with the caller's content type: [`ContentType::Given`]
    /// stores a declared type, [`ContentType::Detect`] recognizes the file
    /// signature. A new file that matches the local-only rules stays on this
    /// device unless `publish` is [`Publish::Force`], like `git add -f`.
    pub fn write_file(
        &self,
        path: &str,
        data: &[u8],
        content_type: ContentType,
        publish: Publish,
    ) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            self.core()?
                .write_file_with(path, data, content_type, publish)?;
            self.changed();
            Ok(())
        })
    }

    /// Write a batch of published files (`Publish::Force`), parallelizing
    /// chunking/compression/encryption and committing in coalesced batches.
    pub fn write_files_published_batch(&self, files: &[(&str, &[u8], ContentType)]) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            self.core()?.write_files_published_batch(files)?;
            self.changed();
            Ok(())
        })
    }

    /// Stream `reader` to EOF into a new version like [`Self::write_file`];
    /// publication is atomic after EOF.
    pub fn write_from_reader<R: Read>(
        &self,
        path: &str,
        reader: &mut R,
        content_type: ContentType,
        publish: Publish,
    ) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            self.core()?
                .write_from_reader_with(path, reader, content_type, publish)?;
            self.changed();
            Ok(())
        })
    }

    /// This device's own gitignore-syntax local-only patterns.
    pub fn local_only_patterns(&self) -> Result<Vec<String>> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(self.core()?.local_only_patterns()?))
    }

    /// Replace this device's local-only patterns; they are never synchronized.
    pub fn set_local_only_patterns(&self, patterns: &[String]) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(self.core()?.set_local_only_patterns(patterns)?))
    }

    pub fn delete_file(&self, path: &str) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            self.core()?.delete_file(path)?;
            self.changed();
            Ok(())
        })
    }

    pub fn exists(&self, path: &str) -> Result<bool> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(self.core()?.exists(path)?))
    }

    pub fn list_files(&self) -> Result<Vec<FileBrief>> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(self.core()?.list_files()?))
    }

    /// Files whose path starts with the literal `prefix`, sorted by path.
    pub fn list_files_with_prefix(&self, prefix: &str) -> Result<Vec<FileBrief>> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(self.core()?.list_files_with_prefix(prefix)?))
    }

    // Attributes

    /// The open attributes of a file or directory, sorted by key.
    pub fn attributes(&self, path: &str) -> Result<Vec<Attribute>> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(self.core()?.attributes(path)?))
    }

    /// One attribute's value.
    pub fn attribute(&self, path: &str, key: &str) -> Result<Option<Vec<u8>>> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(self.core()?.attribute(path, key)?))
    }

    /// Set an attribute and publish the new version. The `cipherfs` namespace
    /// is reserved for values derived from content.
    pub fn set_attribute(&self, path: &str, key: &str, value: &[u8]) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            self.core()?.set_attribute(path, key, value)?;
            self.changed();
            Ok(())
        })
    }

    /// Remove an attribute; whether it existed.
    pub fn remove_attribute(&self, path: &str, key: &str) -> Result<bool> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            let removed = self.core()?.remove_attribute(path, key)?;
            self.changed();
            Ok(removed)
        })
    }

    // Directories

    pub fn list_directory(&self, path: &str) -> Result<Vec<EntryInfo>> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(self.core()?.list_directory(path)?))
    }

    pub fn create_directory(&self, path: &str) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| self.create_directory_with_publish(path, Publish::Rules))
    }

    /// Create a directory; [`Publish::Force`] publishes it even when the
    /// local-only rules would keep it on this device.
    pub fn create_directory_with_publish(&self, path: &str, publish: Publish) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            self.core()?.create_directory_with_publish(path, publish)?;
            self.changed();
            Ok(())
        })
    }

    pub fn remove_directory(&self, path: &str) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            self.core()?.remove_directory(path)?;
            self.changed();
            Ok(())
        })
    }

    pub fn rename_directory(&self, source: &str, destination: &str, overwrite: bool) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            self.core()?
                .rename_directory(source, destination, overwrite)?;
            self.changed();
            Ok(())
        })
    }

    // Stores and peers

    pub fn stores(&self) -> Result<Vec<StoreInfo>> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            Ok(self
                .core()?
                .stores()?
                .into_iter()
                .map(|store| StoreInfo {
                    id: store.id.to_string(),
                    location: store.location,
                    credential_ref: store.credential_ref,
                })
                .collect())
        })
    }

    #[cfg(feature = "webdav")]
    pub fn add_webdav_store(
        &self,
        endpoint_url: &str,
        credentials: WebDavCredentials,
    ) -> Result<String> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            Ok(block(
                self.vault
                    .add_webdav_store(endpoint_url.to_owned(), credentials),
            )??
            .to_string())
        })
    }
    #[cfg(feature = "webdav")]
    pub fn set_webdav_credentials(
        &self,
        store_id: &str,
        credentials: WebDavCredentials,
    ) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            let id = cipherfs::core::normalize_id_input(store_id)
                .parse()
                .map_err(|_| Error::from(CredentialError::Invalid))?;
            block(self.vault.set_webdav_credentials(id, credentials))??;
            Ok(())
        })
    }
    #[cfg(feature = "webdav")]
    pub fn clear_webdav_credentials(&self, store_id: &str) -> Result<bool> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            let id = cipherfs::core::normalize_id_input(store_id)
                .parse()
                .map_err(|_| Error::from(CredentialError::Invalid))?;
            Ok(block(self.vault.clear_webdav_credentials(id))??)
        })
    }
    #[cfg(feature = "webdav")]
    pub fn clear_webdav_credentials_all(&self) -> Result<usize> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(block(self.vault.clear_webdav_credentials_all())??))
    }

    /// Register a store location; returns its canonical base32 identity.
    /// A directory store also receives the self-describing format files; its
    /// folder must leave room for the longest object path on this platform.
    pub fn add_store(&self, location: StoreLocation) -> Result<String> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| self.add_store_with_reference(location, None))
    }

    /// Save only a public reference. Its configured source is resolved fresh by
    /// the owner's transports, never copied into the encrypted vault database.
    pub fn add_store_with_reference(
        &self,
        mut location: StoreLocation,
        credential_ref: Option<CredentialReference>,
    ) -> Result<String> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            cipherfs::sync::stores::detect_cloud_folder(&mut location);
            if let StoreLocation::Volumes { volumes, copies } = &location {
                if credential_ref.is_some() {
                    return Err(Error::InvalidArgument(
                        "Volume groups do not use credentials".into(),
                    ));
                }
                let config = cipherfs::sync::volumes::add_volume_store(
                    self.core()?.as_ref(),
                    volumes.clone(),
                    *copies,
                    cipherfs::core::ObjectNameEncoding::CURRENT,
                )?;
                for volume in volumes {
                    cipherfs::sync::describe_directory_store(&volume.path)?;
                }
                return Ok(config.id.to_string());
            }
            if let StoreLocation::Directory { path, .. } = &location {
                cipherfs::sync::validate_directory_store_root(path)
                    .map_err(|error| Error::InvalidArgument(error.to_string()))?;
                cipherfs::sync::describe_directory_store(path)?;
            }
            let config = StoreConfig {
                creation_layout: None,
                name_encoding: cipherfs::core::ObjectNameEncoding::CURRENT,
                credential_ref,
                id: StoreId::random(),
                location,
            };
            let id = config.id.to_string();
            self.core()?.add_store(config)?;
            Ok(id)
        })
    }

    /// Remove a store by its base32 identity (any case); false if it was not configured.
    pub fn remove_store(&self, id: &str) -> Result<bool> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            let id = parse_store_identity(id)?;
            Ok(self.core()?.remove_store(&id)?)
        })
    }

    /// Saved P2P peer routes, each a NodeAddr JSON document.
    pub fn peers(&self) -> Result<Vec<String>> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            self.core()?
                .local_sync_peers()?
                .iter()
                .map(|route| {
                    let address = cipherfs::sync::node_addr_from_json(route).map_err(|_| {
                        Error::InvalidArgument("saved peer is not a NodeAddr".into())
                    })?;
                    cipherfs::sync::node_addr_to_json(&address).map_err(Error::from)
                })
                .collect()
        })
    }

    /// Replace the saved P2P peer routes; each must be a NodeAddr JSON document.
    pub fn set_peers(&self, peers: &[String]) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            let peers = peers
                .iter()
                .map(|route| {
                    let address = cipherfs::sync::node_addr_from_json(route).map_err(|_| {
                        Error::InvalidArgument("a peer must be a NodeAddr JSON document".into())
                    })?;
                    cipherfs::sync::node_addr_to_json(&address).map_err(Error::from)
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(self.core()?.set_local_sync_peers(&peers)?)
        })
    }

    /// Publish this provisional member's recovery management claim.
    pub fn recovery_claim(&self) -> Result<cipherfs::core::index::SegmentRef> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(block(self.vault.recovery_claim())??))
    }

    /// List authenticated recovery notices and local decisions.
    pub fn recovery_claims(&self) -> Result<Vec<cipherfs::core::RecoveryClaimInfo>> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(block(self.vault.recovery_claims())??))
    }

    /// Accept locally and resume synchronization.
    pub fn accept_recovery_claim(&self, claim: &cipherfs::core::index::SegmentRef) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(block(self.vault.accept_recovery_claim(claim))??))
    }

    /// Publish an explicit signed objection before activation is adopted.
    pub fn object_recovery_claim(&self, claim: &cipherfs::core::index::SegmentRef) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(block(self.vault.object_recovery_claim(claim))??))
    }

    /// Activate this device's claim after its notice period.
    pub fn activate_recovery_claim(&self) -> Result<bool> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(block(self.vault.activate_recovery_claim())??))
    }

    /// Configure unattended acceptance; false only warns.
    pub fn set_recovery_auto_accept(&self, enabled: bool) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(block(self.vault.set_recovery_auto_accept(enabled))??))
    }

    /// Read the effective shared management policy.
    pub fn vault_policy(&self) -> Result<cipherfs::core::VaultPolicy> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(block(self.vault.vault_policy())??))
    }

    /// Publish management policy and wake synchronization.
    pub fn set_vault_policy(&self, policy: cipherfs::core::VaultPolicy) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(block(self.vault.set_vault_policy(policy))??))
    }

    /// List enrolled devices.
    pub fn devices(&self) -> Result<Vec<DeviceInfo>> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            Ok(self
                .core()?
                .list_devices()?
                .into_iter()
                .map(|device| DeviceInfo {
                    device: device.device.to_string(),
                    name: device.name,
                    role: device.role,
                    is_self: device.is_self,
                    revoked: device.revoked,
                    recovery_pending: device.recovery_pending,
                    accepted_through_seq: device.accepted_through_seq,
                    last_sync_ms: device.last_sync_ms,
                })
                .collect())
        })
    }

    pub fn role(&self) -> Result<Role> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(block(self.vault.role())??))
    }

    /// Seal publication tails and mirror an explicitly completed Full write batch.
    pub fn flush_full_write_batch(&self) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(self.core()?.flush_full_write_batch()?))
    }

    pub fn set_role(&self, role: Role) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            block(self.vault.set_role(role))??;
            Ok(())
        })
    }

    /// Pin a directory: a partial device fetches and keeps its current content.
    pub fn pin_directory(&self, path: &str) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(self.core()?.pin_directory(path)?))
    }

    /// Unpin a directory; false if it was not pinned.
    pub fn unpin_directory(&self, path: &str) -> Result<bool> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(self.core()?.unpin_directory(path)?))
    }

    /// This device's pinned directories.
    pub fn pinned_directories(&self) -> Result<Vec<String>> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry)
            .run(|| Ok(self.core()?.local_content_policy()?.pinned_directories))
    }

    // Background synchronization

    /// Start background synchronization with every configured store and
    /// saved peer, like `cipherfs mount` does. Stores that are temporarily
    /// unreachable stay in the retry set.
    pub fn enable_sync(&self) -> Result<SyncStart> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            // Admission accounts for provider resolution/open work, and block rejects
            // runtime-thread reentry before any provider or configured-store I/O.
            let stores = block(self.vault.configured_background_stores())??;
            let core = self.core()?;
            let mut peers = std::collections::BTreeMap::new();
            for route in core.local_sync_peers()? {
                let address = cipherfs::sync::node_addr_from_json(&route)
                    .map_err(|_| Error::InvalidArgument("saved peer is not a NodeAddr".into()))?;
                peers.insert(address.node_id, address);
            }
            let relay = if peers.values().any(|address| address.relay_url().is_some()) {
                cipherfs::sync::RelayConfig::default_relay()
            } else {
                cipherfs::sync::RelayConfig::no_relay()
            };
            let report = SyncStart {
                stores: stores.iter().map(|store| store.name.clone()).collect(),
                peers: peers.len(),
            };
            let options = cipherfs::sync::BackgroundSyncOptions {
                stores,
                relay,
                peers: peers.into_values().collect(),
                ..Default::default()
            };
            block(self.vault.enable_sync(options))??;
            Ok(report)
        })
    }

    /// Stop background synchronization; local operations stay available.
    /// Succeeds when sync is already off.
    pub fn disable_sync(&self) -> Result<()> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            block(self.vault.disable_sync())??;
            Ok(())
        })
    }

    /// Progress and classified failures; `enabled` is false when sync is off.
    pub fn sync_status(&self) -> Result<SyncStatus> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            let peers = match block(self.vault.sync_status())? {
                Ok(peers) => peers,
                Err(SyncedVaultError::SyncNotEnabled) => return Ok(SyncStatus::default()),
                Err(error) => return Err(error.into()),
            };
            let stores = block(self.vault.store_status())??;
            Ok(SyncStatus {
                enabled: true,
                peers: peers
                    .into_iter()
                    .map(|peer| PeerStatus {
                        node_id: cipherfs::sync::node_id_to_text(&peer.node_id),
                        successful_sync_count: peer.successful_sync_count,
                        is_syncing: peer.is_syncing,
                        last_error: peer
                            .last_error
                            .map(cipherfs::sync::BackgroundSyncErrorKind::status_message),
                    })
                    .collect(),
                stores: stores
                    .into_iter()
                    .map(|store| StoreStatus {
                        name: store.name,
                        successful_sync_count: store.successful_sync_count,
                        last_sync_epoch_s: store.last_sync_epoch_s,
                        is_syncing: store.is_syncing,
                        waiting_for_content_segments: store.waiting_for_content_segments,
                        unconfirmed_uploads_count: store.upload_backlog.unconfirmed_count,
                        unconfirmed_uploads_size_bytes: store.upload_backlog.unconfirmed_size_bytes,
                        oldest_unconfirmed_upload_age_ms: store
                            .upload_backlog
                            .oldest_unconfirmed_age_ms,
                        last_error: store
                            .last_error
                            .map(cipherfs::sync::BackgroundSyncErrorKind::status_message),
                    })
                    .collect(),
            })
        })
    }

    /// The local node address for pairing another device's peer list, as a
    /// NodeAddr JSON document. Requires enabled sync.
    pub fn sync_address(&self) -> Result<String> {
        cipherfs::core::audit::AuditContext::local(self.audit_entry).run(|| {
            let address = block(self.vault.sync_addr())??;
            cipherfs::sync::node_addr_to_json(&address)
                .map_err(|error| Error::Runtime(format!("cannot encode node address: {error}")))
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn facade_entry_overrides_reach_workers_and_core_returns_without_secret_identity() -> Result<()>
    {
        use cipherfs::core::audit::*;
        for entry in [AuditEntryPoint::Rust, AuditEntryPoint::Bindings] {
            let root = tempfile::tempdir().map_err(cipherfs::core::Error::from)?;
            let client = Client::create(&root.path().join("v"), "pw")?.with_audit_entry(entry);
            let mut config = client.audit_config()?;
            config.mode_overrides.insert(entry, AuditMode::Required);
            client.set_audit_config(config)?;
            client.write_file(
                "PRIVATE_FACADE_PATH_CANARY",
                b"PRIVATE_FACADE_BODY_CANARY",
                ContentType::Detect,
                Publish::Rules,
            )?;
            assert_eq!(
                client.read_file("PRIVATE_FACADE_PATH_CANARY")?,
                b"PRIVATE_FACADE_BODY_CANARY"
            );
            let core = client.core()?;
            let events: Vec<_> = core
                .local_audit_query_objects()?
                .into_iter()
                .map(|(_, b)| core.decode_audit_segment(&b).map(|s| s.events))
                .collect::<cipherfs::core::Result<Vec<_>>>()?
                .into_iter()
                .flatten()
                .collect();
            assert!(events.iter().any(|e| e.operation == AuditOperation::Write
                && e.event_kind == AuditEventKind::OperationCommitted));
            let read = events
                .iter()
                .find(|e| {
                    e.operation == AuditOperation::Read
                        && e.event_kind == AuditEventKind::OperationProgress
                })
                .unwrap();
            assert_eq!(
                read.output_bytes,
                Some(b"PRIVATE_FACADE_BODY_CANARY".len() as u64)
            );
            assert_eq!(
                read.actor.identity_source,
                AuditIdentitySource::LocalProcess
            );
            assert!(read.actor.application_id.is_none());
            assert!(!serde_json::to_string(&events).unwrap().contains("CANARY"));
            drop(core);
            client.close()?;
        }
        Ok(())
    }

    #[test]
    fn sealed_facade_reopens_with_an_independent_source_and_keeps_reference_configuration()
    -> Result<()> {
        let root = tempfile::tempdir().map_err(cipherfs::core::Error::from)?;
        let path = root.path().join("vault");
        let owner = Client::create(&path, "password")?;
        owner.write_file(
            "file",
            b"sealed facade fixture",
            ContentType::Detect,
            Publish::Rules,
        )?;
        owner.add_unlock_key_source("service", &[0x62; 32])?;
        owner.remove_unlock_source("password")?;
        owner.set_secret_sources_json("{}")?;
        let id = owner.add_store_with_reference(
            StoreLocation::S3 {
                bucket: "fixture".into(),
                region: "test".into(),
                endpoint: None,
                prefix: None,
            },
            Some(CredentialReference {
                source: "files".into(),
                name: "writer".into(),
            }),
        )?;
        owner.seal()?;
        assert!(owner.is_sealed()?);
        assert_eq!(
            owner.read_file("file").unwrap_err().code(),
            ErrorCode::Sealed
        );
        assert!(owner.unseal("password").is_err());
        assert!(
            owner
                .unseal_with_unlock_key("service", &[0x63; 32])
                .is_err()
        );
        assert!(owner.is_sealed()?);
        owner.unseal_with_unlock_key("service", &[0x62; 32])?;
        assert_eq!(owner.read_file("file")?, b"sealed facade fixture");
        assert_eq!(
            owner.stores()?[0].credential_ref.as_ref().unwrap().name,
            "writer"
        );
        assert_eq!(owner.stores()?[0].id, id);
        owner.close()?;
        let owner = Client::open_sealed(&path)?;
        owner.unseal_with_unlock_key("service", &[0x62; 32])?;
        assert_eq!(owner.read_file("file")?, b"sealed facade fixture");
        owner.close()?;
        Ok(())
    }

    #[test]
    fn another_client_reports_locked_until_the_owner_closes() -> Result<()> {
        let root = tempfile::tempdir().map_err(cipherfs::core::Error::from)?;
        let path = root.path().join("vault");
        let owner = Client::create(&path, "synthetic-owner-password")?;
        owner.write_file(
            "retained",
            b"synthetic owner lifecycle content",
            ContentType::Detect,
            Publish::Rules,
        )?;
        for password in ["synthetic-owner-password", "wrong password"] {
            assert!(matches!(
                Client::open(&path, password),
                Err(error) if error.code() == ErrorCode::Locked
            ));
        }
        assert_eq!(
            owner.read_file("retained")?,
            b"synthetic owner lifecycle content"
        );
        owner.close()?;
        assert!(cipherfs::core::read_owner(&path)?.is_none());
        let reopened = Client::open(&path, "synthetic-owner-password")?;
        assert_eq!(
            reopened.read_file("retained")?,
            b"synthetic owner lifecycle content"
        );
        reopened.close()?;
        Ok(())
    }

    #[test]
    fn local_operations_and_sync_lifecycle() {
        let root = tempfile::tempdir().unwrap();
        let vault_dir = root.path().join("vault");
        let client = Client::create(&vault_dir, "password").unwrap();
        // `create` publishes the factory policy, with its local-only defaults.
        let published = client.vault_policy().unwrap();
        assert_eq!(published, cipherfs::core::VaultPolicy::factory());
        client
            .set_vault_policy(cipherfs::core::VaultPolicy {
                key_epoch_rotation_ms: 90 * crate::core::DAY_MS,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            client.vault_policy().unwrap().key_epoch_rotation_ms,
            90 * crate::core::DAY_MS
        );
        client.create_directory("photos").unwrap();
        client
            .write_file(
                "photos/a.bin",
                &[1u8; 70_000],
                ContentType::Detect,
                Publish::Rules,
            )
            .unwrap();
        assert!(client.exists("photos/a.bin").unwrap());
        assert_eq!(
            client.read_range("photos/a.bin", 65_000, 10).unwrap(),
            [1u8; 10]
        );
        assert_eq!(
            client
                .read_range("photos/a.bin", 69_990, 100)
                .unwrap()
                .len(),
            10
        );
        let mut streamed = Vec::new();
        assert_eq!(
            client
                .read_to_writer("photos/a.bin", &mut streamed)
                .unwrap(),
            70_000
        );
        let mut source: &[u8] = b"streamed";
        client
            .write_from_reader(
                "notes.txt",
                &mut source,
                ContentType::Detect,
                Publish::Rules,
            )
            .unwrap();
        assert_eq!(client.read_file("notes.txt").unwrap(), b"streamed");
        assert_eq!(client.list_directory("photos").unwrap().len(), 1);
        assert_eq!(client.list_files().unwrap().len(), 2);
        assert_eq!(client.list_files_with_prefix("photos/").unwrap().len(), 1);
        client.pin_directory("photos").unwrap();
        assert_eq!(client.pinned_directories().unwrap(), ["photos"]);
        assert!(client.unpin_directory("photos").unwrap());
        assert!(!client.unpin_directory("photos").unwrap());
        assert_eq!(client.role().unwrap(), Role::Full);

        let store_dir = root.path().join("store");
        std::fs::create_dir(&store_dir).unwrap();
        let id = client
            .add_store(StoreLocation::Directory {
                cloud_folder: false,
                path: store_dir,
            })
            .unwrap();
        assert_eq!(client.stores().unwrap().len(), 1);
        let store_id: StoreId = id.parse().unwrap();
        assert_eq!(store_id.to_string(), id);
        assert_eq!(
            serde_json::to_value(client.stores().unwrap()).unwrap()[0]["id"],
            id
        );
        for invalid in [
            store_id.to_hex(),
            format!("b3-{id}"),
            "0OIl".into(),
            format!(" {id}"),
        ] {
            assert_eq!(
                client.remove_store(&invalid).unwrap_err().code(),
                ErrorCode::InvalidConfig
            );
        }
        assert_eq!(client.stores().unwrap().len(), 1);
        let node_id =
            cipherfs::sync::node_id_from_text(&client.devices().unwrap()[0].device).unwrap();
        let peer = cipherfs::sync::NodeAddr::new(node_id)
            .with_direct_addresses([std::net::SocketAddr::from(([127, 0, 0, 1], 12345))]);
        let route = cipherfs::sync::node_addr_to_json(&peer).unwrap();
        client.set_peers(std::slice::from_ref(&route)).unwrap();
        assert_eq!(client.peers().unwrap(), vec![route.clone()]);
        assert_eq!(
            cipherfs::sync::node_addr_from_json(&client.peers().unwrap()[0]).unwrap(),
            peer
        );
        let public: serde_json::Value = serde_json::from_str(&route).unwrap();
        let canonical = cipherfs::sync::node_id_to_text(&node_id);
        for invalid in [
            cipherfs::core::DeviceId(*node_id.as_bytes()).to_hex(),
            format!("ed25519-{canonical}"),
            format!("x-wing-{canonical}"),
            "0OIl".into(),
        ] {
            let mut malformed = public.clone();
            malformed["node_id"] = serde_json::Value::String(invalid);
            assert!(client.set_peers(&[malformed.to_string()]).is_err());
            assert_eq!(client.peers().unwrap(), vec![route.clone()]);
        }
        client.set_peers(&[]).unwrap();
        assert_eq!(client.stores().unwrap()[0].id, id);
        assert!(!client.sync_status().unwrap().enabled);
        let start = client.enable_sync().unwrap();
        assert_eq!(start.stores.len(), 1);
        assert!(client.sync_status().unwrap().enabled);
        let local_address =
            cipherfs::sync::node_addr_from_json(&client.sync_address().unwrap()).unwrap();
        assert_eq!(
            cipherfs::sync::node_id_to_text(&local_address.node_id),
            client.devices().unwrap()[0].device
        );
        assert_eq!(
            client.enable_sync().unwrap_err().code(),
            ErrorCode::SyncAlreadyEnabled
        );
        client.disable_sync().unwrap();
        assert!(client.remove_store(&id).unwrap());

        let devices = client.devices().unwrap();
        assert_eq!(devices.len(), 1);
        assert!(devices[0].is_self);
        let device: cipherfs::core::DeviceId = devices[0].device.parse().unwrap();
        assert_eq!(device.to_string(), devices[0].device);
        assert_eq!(devices[0].device.len(), 52);
        assert_eq!(
            serde_json::to_value(&devices).unwrap()[0]["device"],
            device.to_string()
        );
        assert_eq!(
            client.read_file("missing").unwrap_err().code(),
            ErrorCode::NotFound
        );
        let key = client.set_up_recovery_key().unwrap();
        assert!(client.has_recovery_key().unwrap());
        client.close().unwrap();

        let reopened = Client::reset_password_with_recovery_key(
            &vault_dir,
            key.expose_secret(),
            "new password",
        )
        .unwrap();
        assert_eq!(reopened.read_file("notes.txt").unwrap(), b"streamed");
        reopened.close().unwrap();
        assert_eq!(
            Client::open(&vault_dir, "password").unwrap_err().code(),
            ErrorCode::InvalidPassword
        );
    }
}

#[cfg(test)]
#[path = "artifact_options_tests.rs"]
mod artifact_options_tests;
