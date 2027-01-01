//! Two devices of one vault with automatic index synchronization and on-demand reads.
//!
//! Run from the workspace:
//! cargo run --locked -p cipherfs --example sync_synced_vault --no-default-features --features iroh-p2p
//! This demonstration uses temporary local directories and direct QUIC, without a relay.

// An example reports what it did on the terminal.
#![allow(clippy::print_stdout, clippy::print_stderr)]

#[cfg(feature = "iroh-p2p")]
use cipherfs::sync::{BackgroundSyncOptions, RelayConfig, SyncedVault};
#[cfg(feature = "iroh-p2p")]
use std::time::Duration;

#[cfg(feature = "iroh-p2p")]
#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let directories = tempfile::tempdir()?;
    // These credentials are only for disposable example vaults.
    let local_password = "disposable-example-password";
    let first = SyncedVault::create(directories.path().join("first"), local_password).await?;
    // The application approves the new device's signed enrollment request.
    let pending = cipherfs::core::vault::PendingDevice::new("example-second")?;
    let bundle = first.enroll_device(pending.request()?).await?;
    let second = SyncedVault::new(pending.complete(
        directories.path().join("second"),
        local_password,
        &bundle,
        cipherfs::core::LogicalArtifactLimits::default(),
    )?);
    first.enable_sync(local_options()).await?;
    second.enable_sync(local_options()).await?;
    first.add_sync_peer(second.sync_addr().await?).await?;
    second.add_sync_peer(first.sync_addr().await?).await?;

    first
        .put(
            "shared/greeting",
            b"hello from first",
            cipherfs::core::ContentType::Detect,
        )
        .await?;
    wait_for_key(&second, "shared/greeting", true).await?;
    assert_eq!(second.get("shared/greeting").await?, b"hello from first");
    assert_eq!(second.get_range("shared/greeting", 6, 4).await?, b"from");
    second
        .put(
            "shared/reply",
            b"hello from second",
            cipherfs::core::ContentType::Detect,
        )
        .await?;
    wait_for_key(&first, "shared/reply", true).await?;
    assert_eq!(first.get("shared/reply").await?, b"hello from second");
    println!("Both clients received the other client's value through background synchronization.");

    first.delete("shared/greeting").await?;
    wait_for_key(&second, "shared/greeting", false).await?;
    println!("Shared deletion arrived; both clients list the deleted file in the shared trash.");
    first.close().await?;
    second.close().await?;
    Ok(())
}

#[cfg(feature = "iroh-p2p")]
fn local_options() -> BackgroundSyncOptions {
    BackgroundSyncOptions {
        relay: RelayConfig::no_relay(),
        poll_interval: Duration::from_millis(250),
        retry_min_interval: Duration::from_millis(250),
        retry_max_interval: Duration::from_secs(2),
        ..BackgroundSyncOptions::default()
    }
}

// Wait for the index rather than suppressing content authentication or transport errors.
#[cfg(feature = "iroh-p2p")]
async fn wait_for_key(
    client: &SyncedVault,
    key: &str,
    present: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let exists = client
                .list(key)
                .await?
                .iter()
                .any(|entry| entry.path == key);
            if exists == present {
                return Ok::<(), cipherfs::sync::SyncedVaultError>(());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await??;
    Ok(())
}

#[cfg(not(feature = "iroh-p2p"))]
fn main() {
    eprintln!("Enable the iroh-p2p feature to run the synced_vault example.");
    std::process::exit(1);
}
