//! Immutable local command policy. No environment, configuration object or
//! peer advertisement can raise it. Each CLI process validates flags once.
use cipherfs::core::{LocalArtifactOptions, LogicalArtifactLimits};
use std::sync::OnceLock;

struct Selection {
    options: LocalArtifactOptions,
    flagged: bool,
}

static OPTIONS: OnceLock<Selection> = OnceLock::new();

/// Record the validated options; `flagged` says whether any budget flag was given.
pub(crate) fn initialize(options: LocalArtifactOptions, flagged: bool) -> Result<(), &'static str> {
    OPTIONS
        .set(Selection { options, flagged })
        .map_err(|_| "Artifact options were already initialized")
}
pub(crate) fn current() -> LocalArtifactOptions {
    OPTIONS
        .get()
        .map(|selection| selection.options)
        .unwrap_or_default()
}
/// Budgets an active owner must match: only those named by this process's flags.
pub(crate) fn flagged() -> Option<LogicalArtifactLimits> {
    OPTIONS
        .get()
        .filter(|selection| selection.flagged)
        .map(|selection| selection.options.logical_limits())
}
#[cfg(feature = "sync")]
pub(crate) fn engine<'a>(
    vault: &'a cipherfs::core::Vault,
    store: &'a dyn cipherfs::sync::ObjectStore,
) -> cipherfs::sync::VaultSyncEngine<'a> {
    cipherfs::sync::VaultSyncEngine::new(vault, store)
        .with_logical_artifact_limits(current().logical_limits())
        .with_publication_barrier(true)
}
