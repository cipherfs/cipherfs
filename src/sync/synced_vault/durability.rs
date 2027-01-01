//! Wait on exact authenticated content positions while background sync proceeds.
use super::*;
use cipherfs::core::{DurabilityRequirement, VersionDurability};
use std::time::Duration;

/// A durability barrier failure never rolls back a version already committed.
#[derive(Debug, thiserror::Error)]
pub enum DurabilityWaitError {
    /// The owner, local storage or membership state could not be inspected.
    #[error(transparent)]
    Storage(#[from] SyncedVaultError),
    /// The bound elapsed; callers may resume waiting for this same version.
    #[error("Version durability confirmation timed out")]
    Timeout {
        /// Exact version for resuming the barrier without writing again.
        version: VersionId,
        /// Last completed holder observation, absent if Core was unavailable.
        last_observed: Option<VersionDurability>,
    },
}
impl SyncedVault {
    /// Wait for a version's complete content confirmation, not just its metadata.
    /// Nonlocal waits seal publication tails instead of waiting for producer ages.
    /// A timeout or cancellation leaves any earlier local commit intact. Full
    /// devices include this owner only when it is Full and holds all content.
    pub async fn wait_for_durability(
        &self,
        version: VersionId,
        requirement: DurabilityRequirement,
        timeout_ms: u64,
    ) -> Result<VersionDurability, DurabilityWaitError> {
        requirement.validate().map_err(SyncedVaultError::from)?;
        if !(1..=3_600_000).contains(&timeout_ms) {
            return Err(SyncedVaultError::from(cipherfs::core::Error::InvalidConfig(
                "Durability timeout must be 1 to 3600000 ms".into(),
            ))
            .into());
        }
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
        let mut closing = self.state.closing.subscribe();
        self.notify_change();
        let mut last_observed = None;
        loop {
            let status = tokio::select! {
                biased;
                _ = closing.wait_for(|closed| *closed) => return Err(SyncedVaultError::Closed.into()),
                _ = tokio::time::sleep_until(deadline) => return Err(DurabilityWaitError::Timeout { version, last_observed }),
                result = self.core_operation(true, move |vault| {
                    let status = vault.version_durability(&version)?;
                    if requirement != DurabilityRequirement::Local && !status.satisfies(requirement) {
                        vault.flush_pending_records()?;
                        if matches!(requirement, DurabilityRequirement::FullDevices { .. })
                            || vault.pending_remote_packs(1)?.is_empty()
                        {
                            vault.flush_remote_pack(true)?;
                        }
                        if matches!(requirement, DurabilityRequirement::FullDevices { .. }) {
                            vault.flush_full_recovery_boundary(&version)?;
                        }
                    }
                    Ok(status)
                }) => result?,
            };
            if status.satisfies(requirement) {
                return Ok(status);
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(DurabilityWaitError::Timeout {
                    version,
                    last_observed: Some(status),
                });
            }
            last_observed = Some(status);
            tokio::select! {
                biased;
                _ = closing.wait_for(|closed| *closed) => return Err(SyncedVaultError::Closed.into()),
                _ = tokio::time::sleep_until(deadline.min(now + Duration::from_millis(100))) => {}
            }
        }
    }
}
