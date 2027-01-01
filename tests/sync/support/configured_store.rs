//! Register a test's store with a vault, as `store add` does.
//!
//! A store that is not configured does not exist for the vault: a Full keeps
//! no preparation for a store it does not know. The location is a placeholder
//! that nothing opens; these tests hand the store to the engine themselves.

use cipherfs::core::storage::{StoreConfig, StoreLocation};
use cipherfs::core::vault::StoreReclaimer;
use cipherfs::core::{StoreId, Vault};
use cipherfs::sync::{ObjectStore, VaultSyncEngine};

/// Configure `store` on `vault`; with `collects`, this device also becomes
/// its reclaimer. Repeating it is harmless and never ends a reclaimer.
#[allow(dead_code)]
pub fn configure_test_store(
    vault: &Vault,
    store: &dyn ObjectStore,
    collects: bool,
) -> cipherfs::core::Result<StoreId> {
    let id = VaultSyncEngine::new(vault, store)
        .store_id()
        .map_err(|error| cipherfs::core::Error::Other(error.to_string()))?;
    let configured = vault.stores()?.iter().any(|config| config.id == id);
    if !configured {
        vault.add_store(StoreConfig::new(
            id,
            StoreLocation::Directory {
                path: std::env::temp_dir()
                    .join("cipherfs-test-unopened-stores")
                    .join(id.to_string()),
                cloud_folder: false,
            },
        ))?;
    }
    if collects {
        vault.set_store_reclaimer(&id, Some(StoreReclaimer::SameAccess))?;
    }
    Ok(id)
}
