//! Explicit retirement candidate publication and authenticated-cut inspection.
use super::*;

impl Vault {
    /// Targets finalized by an admitted anchor. None means no declaration or
    /// not yet selected by an admitted anchor (`FORMAT.md §7.5`).
    pub fn retirement_finalization_targets(
        &self,
        id: &RetirementId,
    ) -> Result<Option<Vec<VersionId>>> {
        self.audited(crate::core::audit::AuditOperation::Retire, || {
            let inner = self.lock_inner()?;
            let tx = inner.db.read()?;
            Ok(
                crate::core::storage::anchor_retirements::find(&tx, *id)?
                    .map(|batch| batch.targets),
            )
        })
    }
}
