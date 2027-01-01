//! Async pages retain no owner between calls and obey the facade close barrier.
#![cfg(feature = "iroh-p2p")]
#![allow(clippy::unwrap_used)]

use cipherfs::core::{Error, Vault};
use cipherfs::sync::{SyncedVault, SyncedVaultError};

#[tokio::test]
async fn pages_match_convenience_views_and_survive_close_and_reopen() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("v");
    let vault = SyncedVault::new(Vault::create(&path, "password").unwrap());
    for key in ["doc", "docs/a", "docs/deep/b", "docs2/c", "other"] {
        vault
            .put(key, b"base", cipherfs::core::ContentType::Detect)
            .await
            .unwrap();
    }
    vault
        .put("doc", b"updated", cipherfs::core::ContentType::Detect)
        .await
        .unwrap();
    let mut entries = Vec::new();
    let mut after = None;
    loop {
        let page = vault.list_page("doc", 1, after).await.unwrap();
        assert!(page.entries.len() <= 1);
        entries.extend(page.entries);
        after = page.continuation;
        if after.is_none() {
            break;
        }
    }
    assert_eq!(entries, vault.list("doc").await.unwrap());
    let mut versions = Vec::new();
    let mut after = None;
    loop {
        let page = vault.history_page("doc", 1, after).await.unwrap();
        versions.extend(page.entries);
        after = page.continuation;
        if after.is_none() {
            break;
        }
    }
    assert_eq!(versions, vault.history("doc").await.unwrap());
    let list_after = vault.list_page("doc", 1, None).await.unwrap().continuation;
    let history_after = vault
        .history_page("doc", 1, None)
        .await
        .unwrap()
        .continuation;
    assert!(matches!(
        vault.list_page("doc", 0, None).await,
        Err(SyncedVaultError::Core(Error::InvalidConfig(_)))
    ));
    assert!(
        vault
            .list_page("other", 1, list_after.clone())
            .await
            .is_err()
    );
    assert!(
        vault
            .history_page("other", 1, history_after.clone())
            .await
            .is_err()
    );
    // Unpolled requests and their owned continuations must not retain the DB.
    let unpolled_list = vault.list_page("doc", 1, list_after.clone());
    let unpolled_history = vault.history_page("doc", 1, history_after.clone());
    vault.close().await.unwrap();
    let reopened = SyncedVault::new(Vault::open(&path, "password").unwrap());
    assert_eq!(
        reopened
            .list_page("doc", 10, list_after)
            .await
            .unwrap()
            .entries,
        entries[1..]
    );
    assert_eq!(
        reopened
            .history_page("doc", 10, history_after)
            .await
            .unwrap()
            .entries,
        versions[1..]
    );
    assert!(matches!(unpolled_list.await, Err(SyncedVaultError::Closed)));
    assert!(matches!(
        unpolled_history.await,
        Err(SyncedVaultError::Closed)
    ));
    assert!(matches!(
        vault.list_page("", 1, None).await,
        Err(SyncedVaultError::Closed)
    ));
    reopened.close().await.unwrap();
}
