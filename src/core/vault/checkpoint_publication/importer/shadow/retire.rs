//! Durable reclamation of closed checkpoint workspace roots.
use super::*;
use crate::core::storage::metadata_store::closed_checkpoint_root_prefix;

pub(super) fn check(inner: &VaultInner, row: &Registration) -> Result<()> {
    if row.0.retirement_phase != RETIREMENT_DIRECTORY_SYNCED {
        return Ok(());
    }
    let closed = inner.db.checkpoint_root_view(row.fence()?, true)?;
    if !closed.read()?.native().table_names()?.is_empty() {
        return Err(invalid("Retired checkpoint workspace roots reappeared"));
    }
    Ok(())
}

impl Vault {
    /// Reclaim closed checkpoint workspace roots. The first step records
    /// disposal intent. The next commits root removal with its receipt.
    pub fn reclaim_checkpoint_shadow(&self, name: ObjectName) -> Result<bool> {
        self.audited(crate::core::audit::AuditOperation::Gc, || {
            let inner = self.lock_inner()?;
            let mut row = registered(&inner, name)?;
            if !row.0.published && !row.0.cancelled {
                return Err(Error::InvalidConfig(
                    "Only closed checkpoint shadows can be reclaimed".into(),
                ));
            }
            if row.0.retirement_phase == RETIREMENT_DIRECTORY_SYNCED {
                check(&inner, &row)?;
                return Ok(true);
            }
            let tx = inner.db.write()?;
            let complete = row.0.retirement_phase == RETIREMENT_DELETION_INTENT;
            if complete {
                let native = tx.coordinated_transaction()?;
                let prefix = closed_checkpoint_root_prefix(row.fence()?.0.generation);
                for name in native.table_names()? {
                    if name.starts_with(&prefix) {
                        native
                            .delete_table(crate::core::storage::kv::TableDef::new(&name))
                            .map_err(db_error)?;
                    }
                }
                row.0.retirement_phase = RETIREMENT_DIRECTORY_SYNCED;
            } else {
                row.0.retirement_phase = RETIREMENT_DELETION_INTENT;
            }
            tx.put_sealed(Table::CompactionJournal, &key(name)?, &row)?;
            tx.commit()?;
            shadow_exit(if complete {
                "after-shadow-retirement-complete"
            } else {
                "after-shadow-retirement-intent"
            });
            Ok(complete)
        })
    }
}
